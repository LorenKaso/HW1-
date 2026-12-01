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

## Applying the fixes

From the repository root, initialize EspoCRM at the pinned 9.0.0 commit and apply the patch.

```sh
git submodule update --init espocrm
git -C espocrm apply --check ../phase7-remediation/espocrm-remediation.patch
git -C espocrm apply ../phase7-remediation/espocrm-remediation.patch
```

For a built deployment, ensure the updated Template Manager template reaches the served template bundle and clear the application cache before verifying the view.
