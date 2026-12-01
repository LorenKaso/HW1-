# 9. Remediation {#s9}

Phase 5 confirmed three vulnerabilities in **two categories**: OS command injection (L1) and HTML / content injection (L10, L7). That meets the "at least two confirmed vulnerabilities, preferably in different categories" requirement of §9, so all three are fixed. Each fix addresses the **root cause**: removing shell interpretation for L1, and output encoding suited to the context for L10 and L7. None of them filters a particular payload. The source patch is `phase7-remediation/espocrm-remediation.patch` (Appendix I). It applies cleanly to tag 9.0.0. The full Phase 7 write-up is `phase7-remediation/remediation.md`, and the after-fix evidence is in `phase5-verify/raw/*-fix-after.*`.

```bash
git submodule update --init espocrm
git -C espocrm apply --check ../phase7-remediation/espocrm-remediation.patch
git -C espocrm apply ../phase7-remediation/espocrm-remediation.patch
```

## 9.1 Vulnerability 1 — L1: OS command injection in the WebSocket access check {#s9-1}

- **Root cause.** The access-check command was built as a **shell string**. Values from the subscription topic were spliced in by sequential `str_replace` calls, each value wrapped in `escapeshellarg`. Because each replacement rescans the whole string, a later replacement can rewrite text inside an earlier, already-quoted value. That breaks the quoting and lets the shell see `;`.
- **Original vulnerable code** (`application/Espo/Core/WebSocket/Pusher.php`):

@@git application/Espo/Core/WebSocket/Pusher.php | 120-123, 243-273

- **Fixed code** (the exact `Pusher.php` hunks of the patch):

@@pre phase7-remediation/espocrm-remediation.patch | lines=1-68

- **Explanation of the fix.** The command is now an **argument array** passed to Symfony `Process`, which runs the program directly (`execvp`-style), so **no shell is involved**. Each value reaches the program as exactly one argument, and metacharacters such as `;`, quotes and `$(` are inert. The placeholders are substituted in **one pass** (`strtr`), so a value can never be substituted again into another placeholder. This fixes the command-execution mechanism itself, as §7.2 Example B of the assignment requires, instead of trying to quote better. `symfony/process` is already a dependency of EspoCRM, and the `=== 'true'` check is unchanged.
- **Regression test.** A legitimate topic, `recordUpdate.Account.5a1b2c3d`, produces the clean argument list `['command.php','AclCheck','--userId=…','--scope=Account','--id=5a1b2c3d','--action=read']`, and the program receives it unchanged (case 1 in Appendix E.26). `php -l` on the modified file passes.
- **SAST/DAST retest results.**
    - **Runtime retest:** the harness (Appendix E.25) runs the Phase 5 attack topic through both versions in the same container (PHP 8.3.16, with the real Symfony `Process`). Through the **original** code, the positive control, the injected `id` ran and created `/tmp/PWNED` (`uid=0(root)`). Through the **fixed** code, the program received `--scope=:id` and `--id=; id > /tmp/PWNED ; echo ` as two literal arguments, and **`/tmp/PWNED` was not created** (Appendix E.26).
    - **Semgrep:** the `php-dangerous-exec-nonliteral` hit at `Pusher.php:123` (S1, the confirmed breakout) **is gone**. The remaining hit, `:426`, is the unchanged auth-token sink (it was `:414`, shifted by the added lines), which §7 judged safe because of its allow-list.
    - **DAST:** not applicable, since ZAP cannot reach the WebSocket channel (§8.2, Q10).

## 9.2 Vulnerability 2 — L10: HTML injection from record fields into outgoing email {#s9-2}

- **Root cause.** `Formatter::formatAttributeValue()` returned free-text record values into the **HTML** email body without HTML encoding. `nl2br` only converts newlines and does not encode. `Processor.php:287` then splices the value into the HTML verbatim.
- **Original vulnerable code** (`application/Espo/Tools/EmailTemplate/Formatter.php`):

@@git application/Espo/Tools/EmailTemplate/Formatter.php | 114-128, 168-177

- **Fixed code:**

@@pre phase7-remediation/espocrm-remediation.patch | lines=69-89

- **Explanation of the fix.** `htmlspecialchars(…, ENT_QUOTES, 'UTF-8')` encodes the value for the HTML context at the one point that feeds the HTML body. This is output encoding, not a payload blacklist. The `$isPlainText` flag, which `Processor.php:275` already passes as `!$isHtml`, keeps the `text/plain` part raw, as it should be. `nl2br` still runs after the encoding, so real line breaks are preserved. **Two residuals are documented, not patched:**
    - `Formatter.php:120` (WYSIWYG fields) is left raw on purpose, because these fields are meant to carry rich HTML. They need a server-side allow-list sanitizer, not blind encoding.
    - The stream-notification emails (`EmailNotification/Processor.php:326, :492, :797` → `{{{post}}}`) should use Michelf Markdown with `no_markup = true`, or sanitize the output.
- **Regression test.** We sent an email from the same template with the benign description `"Line one.\nLine two & <ok>."`. The delivered `text/html` was `<p>About: Line one.<br />\nLine two &amp; &lt;ok&gt;. — end.</p>`: line breaks are kept, the special characters are safely encoded, and the content is intact. The `text/plain` part was unaffected.
- **SAST/DAST retest results.**
    - **Runtime retest (MailHog):** the same payload as in §7 now arrives as **literal text** in the HTML part. There is no link element and no image element (Appendix E.28, Figure 9.2).
    - **Semgrep:** `php-email-html-injection` **still matches `Formatter.php:127`**, which is now a false positive. The rule is a plain pattern match on `nl2br($X)` and cannot tell that the argument is now encoded. A `pattern-not: nl2br(htmlspecialchars(...))` clause would clear it. This illustrates the SAST limitation described in §5.4.
    - **DAST:** not applicable (the output goes to email).

## 9.3 Vulnerability 3 — L7: HTML injection in the Template Manager title {#s9-3}

- **Root cause.** The Template Manager rendered route-supplied title text as **raw HTML** with the Handlebars triple-stash `{{{title}}}`. Part of the title comes from the URL fragment, through the raw-key fallback of `translate()`.
- **Original vulnerable code:** `client/res/templates/admin/template-manager/edit.tpl:2`, `<h4>{{{title}}}</h4>` (see the excerpt in §7, L7).
- **Fixed code:**

@@pre phase7-remediation/espocrm-remediation.patch | lines=90-100

- **Explanation of the fix.** `{{ }}` applies Handlebars' built-in HTML-entity encoding at the output sink. The title is never meant to contain HTML, so nothing legitimate is lost, and any injected tag is shown as inert text. The other triple-stash placeholders in the file (`{{{subjectField}}}`, `{{{bodyField}}}`) render child views and were left unchanged on purpose. *Recommended in addition:* the server should reject unknown `scope` values in `getTemplate`.
- **Regression test.** Opening the Template Manager edit view for a normal template still renders correctly: the template list, the Save / Cancel / Reset to Default buttons and the subject and body editors are all present, and the title text is correct.
- **SAST/DAST retest results.**
    - **Runtime retest (headless Edge, CSP as shipped):** the vector that produced a live `<b>` before the fix now shows the literal text `Note about Post · <b>INJ77`. No element is created, with 0 dialogs and 0 CSP violations (Appendix E.27, Figure 9.1).
    - **Semgrep:** the `{{{title}}}` hit at `edit.tpl:2` (S4) **is gone**. The remaining hits at `:19` and `:25` are the child-view placeholders.

@@img phase5-verify/raw/L7-fix-after.png | **Figure 9.1** – L7 after the fix: the same link now shows `<b>INJ77` as literal text in the title, and the view still renders normally. | 75%

@@img phase5-verify/raw/L10-fix-after.png | **Figure 9.2** – L10 after the fix: the delivered email (MailHog, HTML tab) shows the injected markup as encoded text. | 75%

## 9.4 SAST re-test and further hardening {#s9-4}

**Semgrep re-run** (`phase7-remediation/sast-retest/`). We used the same tool version, the same pinned image, the same 7 rules and the same flags as Phase 3. Both scans ran on the same extracted copy of `edc39c2`, first unpatched and then patched, so the patch is the only difference. The unpatched scan reproduces Phase 3 exactly (499 findings).

| Finding | Rule | Before | After | Reading |
|---|---|---|---|---|
| L1 | `php-dangerous-exec-nonliteral` | `Pusher.php:123`, `:414` | `:426` only | The confirmed sink is gone. `:426` is the safe auth-token sink, moved down by the added lines. |
| L7 | `handlebars-triple-stash-targeted` / `-audit` | `edit.tpl:2`, `:19`, `:25` | `:19`, `:25` | `{{{title}}}` is gone. The other two are child-view placeholders. |
| L10 | `php-email-html-injection` | `Formatter.php:127` | `Formatter.php:127` | Still flagged, but now a false positive (the pattern cannot see the encoder). Fixed according to the runtime retest. |

Totals: **499 → 496.** Every hit outside the three patched files is identical before and after, so the patch introduced no new findings. The full comparison is in Appendix C.5.

**Hardening recommended beyond the confirmed findings.** These issues were not confirmed as exploitable as shipped, but each one has a weak layer:

| Finding | Recommendation |
|---|---|
| L8 | Replace the `moderateSanitizeHtml` regex blacklist with DOMPurify on the template-body fields. Today only the CSP stops five working bypasses, and an admin can disable the CSP. |
| L10 residuals | Use a server-side allow-list sanitizer for WYSIWYG values in email (`Formatter.php:120`), and set `no_markup = true` (or sanitize) for stream-notification emails. |
| L11 | Add `sandbox="allow-same-origin allow-popups"` to the email-body iframe, sanitize again after `processQuotePart`, and upgrade DOMPurify 2.5.6. |
| L5 | Remove the service objects from the template render context, restrict template authorship, and add a test asserting the LightnCandy flags. |
| L6 | Escape the helper arguments before building the `SafeString`. |
