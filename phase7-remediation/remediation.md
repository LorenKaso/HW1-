# Phase 7 — Remediation

**Scope.** Phase 5 confirmed **three** findings (tally **3 Confirmed / 8 False positive / 2 Unconfirmed**):
**L7** (admin template-manager title) and **L10** (record free-text field into outgoing-email HTML),
both HTML/content injection; and **L1** (WebSocket access-check OS command injection, CWE-78). All
three are remediated here. The fixes are in [espocrm-remediation.patch](espocrm-remediation.patch) for EspoCRM 9.0.0. L7 and L10 are fixed by context-appropriate output
encoding; L1 is fixed by removing shell interpretation at the command-execution sink. No other finding
and no Phase 5 or Phase 6 classification is changed.

---

## L7 — HTML injection via the template-manager title

1. **Root cause.** The Template Manager rendered route-supplied title text as raw HTML.

2. **Why the original was insecure.** Unescaped title text could create an HTML element in the admin header.

3. **The secure fix (what + where).** Change the sink from triple-stash to double-stash so the value
   is HTML-escaped: `client/res/templates/admin/template-manager/edit.tpl:2`,
   `{{{title}}}` → `{{title}}`.

4. **Why it addresses the root cause.** `{{ }}` applies Handlebars' built-in HTML-entity encoding at
   the output sink — context-appropriate output encoding, not payload blacklisting. The `title`
   value carries no intended HTML, so nothing legitimate is lost; any injected tag is rendered as
   inert text.

5. **Modified source — before/after.**
   `client/res/templates/admin/template-manager/edit.tpl:2`
   ```diff
   - <h4>{{{title}}}</h4>
   + <h4>{{title}}</h4>
   ```

6. **Regression testing.** Loaded the Template Manager edit view for a normal template; the view
   renders and the title displays correctly (only the title value is now entity-escaped). No UI
   breakage; the other sinks in the file (`{{{subjectField}}}`, `{{{bodyField}}}`) are framework
   sub-view renders and were intentionally left unchanged.

7. **After-fix runtime check.** The title displayed literal markup in headless Edge with the shipped CSP. The check recorded zero dialogs and zero CSP violations.

8. **Evidence.** [Lab results](../phase5-verify/raw/L7-fix-after.txt) and [screenshot](../phase5-verify/raw/L7-fix-after.png).

---

## L10 — HTML injection: record free-text field into outgoing-email HTML

1. **Root cause.** The mail template formatter passed free-text values into the HTML body without HTML encoding.

2. **Why the original was insecure.** The resulting email could contain unintended markup.

3. **The secure fix (what + where).** HTML-encode the value for the HTML-email context inside the
   Formatter, keeping the `text/plain` branch raw:
   - `Formatter.php:127` (text field, HTML context): wrap in `htmlspecialchars(...)`.
   - `Formatter.php:176` (generic string): encode only when not plain text.

4. **Why it addresses the root cause.** `htmlspecialchars($value, ENT_QUOTES, 'UTF-8')` is
   context-appropriate output encoding at the single chokepoint that feeds the HTML body, not
   payload blacklisting. The `$isPlainText` guard (the method already receives `!$isHtml` from
   `Processor.php:275`) leaves the `text/plain` part and the template's own intended markup
   untouched; `nl2br` still runs so legitimate line breaks render.

5. **Modified source — before/after.**
   `application/Espo/Tools/EmailTemplate/Formatter.php:127`
   ```diff
   - return nl2br($value);
   + return nl2br(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
   ```
   `application/Espo/Tools/EmailTemplate/Formatter.php:176`
   ```diff
   - return $value;
   + return $isPlainText ? $value : htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
   ```
   **Documented residual:** `Formatter.php:120` (WYSIWYG field) is intentionally left raw — WYSIWYG
   is meant to carry rich HTML, so blind `htmlspecialchars` would corrupt legitimate formatting. The
   correct treatment is a server-side HTML **sanitizer** (allow-list), which needs a library and is
   out of scope for the two confirmed free-text sinks; recorded here as follow-up.
   **Second residual (not patched):** the stream-notification emails in
   `Tools/EmailNotification/Processor.php` (`:326`, `:492`, `:797`, the Semgrep S3 hits) print the post
   through `{{{post}}}` after Michelf Markdown (`no_markup = false`) or `nl2br`. Phase 5 established
   this path by code reading only (it was not the confirmed L10 vector), so it is left as a
   recommendation: render posts with `no_markup = true` or sanitize the Markdown output.

6. **Regression testing.** Sent an email from the same template with a benign
   `Account.description` ("Line one.\nLine two & <ok>."). Delivered `text/html`:
   `<p>About: Line one.<br />\nLine two &amp; &lt;ok&gt;. — end.</p>` — line breaks preserved
   (`<br />`), ampersand/angle-brackets safely encoded, content intact. The `text/plain` part was
   unaffected (still raw text, correct for that context).

7. **After-fix runtime check.** The email delivered to MailHog displayed the test markup as text. A normal multiline value kept its line breaks.

8. **Evidence.** [Lab results](../phase5-verify/raw/L10-fix-after.txt) and [screenshot](../phase5-verify/raw/L10-fix-after.png).

---

## L1 — OS command injection in the WebSocket access-check

1. **Root cause.** The WebSocket access check assembled a shell command using values from subscription topics.

2. **Why the original was insecure.** Sequential substitution could rewrite part of an already escaped argument and break its quoting.

3. **The secure fix (what + where).** Stop invoking a shell. `getAccessCheckCommandForTopic()` now
   returns an **argv array** (each flag/value a discrete element), and the `onSubscribe` sink runs it
   through **Symfony `Process`** with that array — no shell parsing. `escapeshellarg` is removed (no
   shell to defend). `Core/WebSocket/Pusher.php:243-273` (builder) and `:122-123` (sink).

4. **Why it addresses the root cause.** Passing a fixed argv array to `Process` executes the program
   directly (execvp semantics): every parameter reaches the program verbatim as one argument and is
   **never interpreted by a shell**, so `;`, quotes and other metacharacters are inert. This fixes the
   **execution mechanism** rather than trying to quote correctly (§7.2 Example B); the sequential
   `str_replace`/`escapeshellarg` quoting bug ceases to exist. Substitution is done in a single pass
   with `strtr`, so a value cannot be re-substituted into another placeholder.

5. **Modified source — before/after.**
   `application/Espo/Core/WebSocket/Pusher.php` — builder (`:243-273`):
   ```diff
   - private function getAccessCheckCommandForTopic(ConnectionInterface $conn, $topic): ?string
   + private function getAccessCheckCommandForTopic(ConnectionInterface $conn, $topic): ?array
     {
         ...
   -     $command = $this->phpExecutablePath . " command.php " . $data['accessCheckCommand'];
   -
   -     foreach ($params as $key => $value) {
   -         $command = str_replace(
   -             ':' . $key,
   -             escapeshellarg($value),
   -             $command
   -         );
   -     }
   -
   -     return $command;
   +     $replacements = [];
   +
   +     foreach ($params as $key => $value) {
   +         $replacements[':' . $key] = (string) $value;
   +     }
   +
   +     $argv = ['command.php'];
   +
   +     foreach (explode(' ', $data['accessCheckCommand']) as $token) {
   +         $argv[] = strtr($token, $replacements);
   +     }
   +
   +     return $argv;
     }
   ```
   `application/Espo/Core/WebSocket/Pusher.php` — sink (`:122-123`):
   ```diff
     if ($checkCommand) {
   -     $checkResult = shell_exec($checkCommand);
   +     $process = new Process(array_merge([$this->phpExecutablePath], $checkCommand));
   +     $process->run();
   +
   +     $checkResult = trim($process->getOutput());
   ```
   (Import added: `use Symfony\Component\Process\Process;` — `symfony/process` is already a declared
   dependency. `trim()` covers the trailing newline `Process` output carries; the `=== 'true'`
   access-check comparison is preserved.)

6. **Regression testing.** With a legitimate `topicId = recordUpdate.Account.5a1b2c3d`, the builder
   produces clean discrete arguments
   `['command.php','AclCheck','--userId=…','--scope=Account','--id=5a1b2c3d','--action=read']`, which
   the process receives unchanged (`phase5-verify/raw/L1-fix-after.txt`, case 1), so a valid
   subscribe still passes the same arguments to the access check. `php -l` on the modified file
   passes. (The access-check program itself, `command.php AclCheck`, was not run in the harness; it
   is replaced by `printf`, which echoes the arguments it receives.)

7. **After-fix runtime check.** The harness runs the Phase 5 attack topic
   `recordUpdate.:id.; id > /tmp/PWNED ; echo ` twice in the same container (PHP 8.3.16, the real
   Symfony `Process` from the image's `vendor/`). Through the **original** logic, a positive control,
   the injected `id` ran and created `/tmp/PWNED`. Through the **fixed** logic, the program received
   `--scope=:id` and `--id=; id > /tmp/PWNED ; echo ` as two literal arguments, and `/tmp/PWNED` was
   **not** created.

8. **Evidence.** [Lab results](../phase5-verify/raw/L1-fix-after.txt) and the
   [harness](../phase5-verify/raw/L1-fix-after.php) (benign regression, attack payload before the fix,
   and attack payload after the fix). Reproduce from the `HW1` folder:
   `docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t espocrm/espocrm:9.0.0-apache /t/L1-fix-after.php`.
   As in Phase 5, the harness mirrors the patched builder and sink; the full WebSocket daemon was not
   started.

---

## SAST re-test (Semgrep, before vs. after the patch)

§9 step 7 asks for the relevant SAST/DAST test to be re-run. The runtime re-tests are in each section
above (step 7). The SAST re-run used the Phase 3 tool and rules unchanged: Semgrep CE 1.186.0 (same
pinned image digest), the 7 custom rules in `phase3-sast/custom-rules/`, same flags. Both scans ran on
the same extracted copy of `edc39c2`: first unpatched, then with `espocrm-remediation.patch` applied, so
the patch is the only difference. The unpatched scan reproduces Phase 3 exactly (499 findings, 4,143
targets). Scripts: `sast-retest/run_retest.sh`, `sast-retest/compare.py`; output:
`sast-retest/semgrep-before.json`, `semgrep-after.json`, `semgrep-after.txt`, and the comparison
`sast-retest/retest-summary.txt` (run 2026-12-01).

| Finding | Rule | Before | After | Reading |
|---|---|---|---|---|
| L1 | `php-dangerous-exec-nonliteral` | `Pusher.php:123` and `:414` | `:426` only | The `:123` sink (S1, the confirmed L1 breakout) is gone: there is no `shell_exec` left in that path. `:426` is the unchanged authToken sink (`:414` before, shifted by the 12 added lines), which Phase 5 judged safe because of the `[A-Za-z0-9-]` allow-list. |
| L7 | `handlebars-triple-stash-targeted` + `-audit` | `edit.tpl:2`, `:19`, `:25` | `:19`, `:25` | The `{{{title}}}` hit at `:2` (S4) is gone. `:19`/`:25` are the child-view placeholders `{{{subjectField}}}`/`{{{bodyField}}}`, dismissed in Phase 3 and unchanged by design. |
| L10 | `php-email-html-injection` | `Formatter.php:127` | `Formatter.php:127` | **Still flagged, now a false positive.** The rule is a plain pattern match on `nl2br($X)`; the line is now `nl2br(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'))`, which the rule cannot tell apart. The runtime re-test (L10 step 7) is the evidence that the fix works. A `pattern-not: nl2br(htmlspecialchars(...))` would clear it. |

Totals: 499 → 496 (`php-dangerous-exec-nonliteral` 4 → 3, `handlebars-triple-stash-targeted` 5 → 4,
`handlebars-triple-stash-audit` 416 → 415). Every hit outside the three patched files is identical
before and after, so the patch introduced no new SAST findings. Only one of the three fixes is
undetectable to the rule set (L10). That is the Phase 3/6 limitation again: a pattern rule sees the sink
but not the encoder around it.

---

## Applying the fixes

From the repository root, initialize EspoCRM at the pinned 9.0.0 commit and apply the patch.

```sh
git submodule update --init espocrm
git -C espocrm apply --check ../phase7-remediation/espocrm-remediation.patch
git -C espocrm apply ../phase7-remediation/espocrm-remediation.patch
```

For a built deployment, ensure the updated Template Manager template reaches the served template bundle and clear the application cache before verifying the view.
