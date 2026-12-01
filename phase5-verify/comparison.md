# Phase 5 – Independent Verification and Technical Analysis

**Target:** EspoCRM 9.0.0 (commit `edc39c2`), local Docker instance, authenticated as admin. See `verify-config.md` for the environment, versions, and test data. Evidence: `raw/`. The verification scripts ran from a throwaway scratch workspace and are not retained in the repo, except the L1 PoC harness (`raw/L1-cmdi-poc.php`), kept so that runtime result is reproducible.

## 1. What Phase 5 verifies, and why this set

Assignment §7.1 requires full independent verification of **every finding reported by at least two of the three approaches** (LLM, SAST, DAST). Working through the three phase CSVs:

- **SAST (Semgrep, custom rules — Phase 3)** reported S1–S7, mapping to **L1 (S1), L5 (S2), L6/L10 (S3), L7 (S4), L12 (S5), L8 (S6), L11 (S7)** → overlaps the LLM on L1, L5, L6, L7, L8, L10, L11, L12.
- **DAST (ZAP) automatic** reported only the Stream SQLi (D1/D2, both FP, LLM judged that surface safe) → DAST-only.
- **DAST manual** tests **D3/D4/D5/D6** were deliberate tests of LLM candidates, logged as DAST findings — the genuine **LLM + DAST** overlaps.

So the two-of-three set is **{L1, L4, L5, L6, L7, L8, L9, L10, L11, L12}** — SAST∩LLM contributes L1, L5, L6, L7, L8, L10, L11, L12; LLM∩DAST adds L4 and L9. **L2** is LLM-only with an *adjacent* DAST test (D6 tested the `q`/`textFilter` SQLi surface, not the `where[]` path), so strictly it is not two-of-three; it is verified here **in full anyway**, beyond the §7.1 requirement, because it shares the SQLi surface. The remaining single-approach findings are **L3** (LLM only) and the **Stream SQLi** (DAST only). The standard Semgrep run is out of scope for Phase 3 (custom rules only), so its path/SSRF matches are not counted.

> Per the rubric, a well-reasoned *False positive* / *Unconfirmed* earns the same credit as *Confirmed*, and a finding is **not** called a false positive merely because it could not be reproduced — every classification below rests on a positively-identified control, verified at runtime or in the real code.

**Duplicate consolidation (§7.1 "Duplicate").** The DAST findings are tests of LLM hypotheses and are merged, not counted separately: **D3 = DAST test of the L8 hypothesis on the standard WYSIWYG path → merged into L8**; **D4 → merged into L12**; **D5 → merged into L9**; **D6 → merged into L4** (and the adjacent L2 surface). **D1 and D2** are one underlying issue (Stream-params SQLi), counted once as **D1**. The `merged_source_ids` column in `findings.csv` lists the original Phase 2–4 IDs so each appears exactly once.

## 2. Per-finding verification (§7.1)

---
### L1 — OS command injection via the WebSocket access-check → **Confirmed (OS command injection; reachable only with WebSocket enabled)**

*Reported by:* LLM (A+B) as F1/CMDI-1; SAST (S1). *Verification procedure:* read both `shell_exec` sinks, trace each attacker-controlled input, test the two controls (the authToken allow-list and the per-param `escapeshellarg`), then **run the exact vulnerable command-build logic (`:197-212`, `:217-238`, `:262-270`) verbatim, with the real `webSocket.json` template, in the deployment's own PHP (PHP 8.3.16, inside `espocrm/espocrm:9.0.0-apache`) and execute the result through `shell_exec` exactly as `:123` does** — evidence `raw/L1-cmdi-poc.txt`, harness `raw/L1-cmdi-poc.php`.

- **A. Code.** `Core/WebSocket/Pusher.php`, two `shell_exec` sinks: **Sink 1 — `:123`** `shell_exec($checkCommand)` (built in `getAccessCheckCommandForTopic`, `:243-273`); **Sink 2 — `:414`** `shell_exec($this->phpExecutablePath . " command.php AuthTokenCheck " . $authToken)`.
- **B. Source.** The two sinks sit at different trust points (matching Phase 1 F9). **Sink 1 — topicId:** reached only by an **authenticated** client — `onSubscribe` runs the access-check command only after the connection is bound to a user (`getUserIdByConnection`, `:110`/`:248-254`), so it needs a valid prior `onOpen`. The subscribe **topicId** supplies `scope`, `id` (`:247`). **Sink 2 — authToken:** reached **before authentication** — the connection-query **`authToken`** (`:377-379`) flows to `shell_exec` inside `onOpen` (`:390`→`:414`), which *is* the token-check step, so any client that can open a WebSocket reaches it without logging in first. The confirmed breakout is on Sink 1 (authenticated); Sink 2 is pre-auth but safe (see D).
- **C. Data flow.** *Sink 2:* `authToken` → `preg_replace('/[^a-zA-Z0-9\-]+/','', …)` (`:387`) → concatenated → `shell_exec` (`:414`). *Sink 1:* topicId → `getParamsFromTopicId` → `$params` (`scope`, `id`) + `$params['userId']` → metadata template `AclCheck --userId=:userId --scope=:scope --id=:id --action=read` (`Resources/metadata/app/webSocket.json`) → `foreach` runs `str_replace(':'.$key, escapeshellarg($value), $command)` per param, **in order scope, id, userId** (`:264-270`) → `shell_exec` (`:123`).
- **D. Controls.** *Sink 2 — allow-list (effective):* `preg_replace` keeps only `[A-Za-z0-9-]`, stripping every shell metacharacter and space, so the token cannot break out — **safe**. *Sink 1 — `escapeshellarg` per param (defeated by ordering):* each value is quoted correctly in isolation, but the replacements are **sequential `str_replace` on the whole string**, and the metadata lists `:scope` **before** `:id`; an earlier value containing a later placeholder's text is edited by the later `str_replace` **inside** its own quotes, breaking the quoting.
- **E. Exploitability.** *Sink 2:* not exploitable (allow-list). *Sink 1:* exploitable — `topicId = "recordUpdate.:id.; id > /tmp/PWNED ; echo "` gives `scope=":id"`, `id="; id > /tmp/PWNED ; echo "`; after `:scope` → `… --scope=':id' --id=:id …`, then replacing `:id` (both occurrences, including the one now inside the `--scope` quotes) → `… --scope=''; id > /tmp/PWNED ; echo '' --id='; id > /tmp/PWNED ; echo ' …`, leaving the `;` after `--scope=''` **unquoted** → a second OS command runs.
- **F. Controlled test (runtime, `raw/L1-cmdi-poc.txt`, harness `raw/L1-cmdi-poc.php`, 2026-12-01).** The exact command-build logic (`getCategoryData` `:197-212`, `getParamsFromTopicId` `:217-238`, the `str_replace`/`escapeshellarg` loop `:262-270`) was copied verbatim with the real `recordUpdate` metadata and run in the deployment's own PHP (**PHP 8.3.16**, inside `espocrm/espocrm:9.0.0-apache`); the built string was executed via `shell_exec` exactly as `:123` does, with the `php command.php` prefix stubbed to the harmless `true` so nothing runs against a live instance. **Result:** the built command was `… --scope=''; id > /tmp/PWNED ; echo '' --id='; …`, the injected `id` **executed**, and `/tmp/PWNED` was created containing `uid=0(root) gid=0(root) groups=0(root)`. That uid is the harness's own (the image's default user); that the *daemon* also runs as root was checked separately in the same image: `docker-websocket.sh:338` starts `websocket.php` with no privilege drop and the image sets no `USER`. So in the official Docker deployment the injection is RCE as root. The benign control (`recordUpdate.Account.5a1b2c3d`) built a correctly-quoted, inert command.
- **G. Classification: Confirmed (OS command injection; reachable only with WebSocket enabled).** The breakout was reproduced at runtime in the deployment's PHP, so it is a genuine CWE-78, not a false positive. The **reachability** gate is reported honestly: `useWebSocket` defaults to **false** (`Resources/defaults/config.php:264`) and the `shell_exec` runs only inside the WebSocket daemon — but the ZeroMQ extension is already bundled in the 9.0.0 image (`php -m` lists `zmq`), so enabling WebSocket is a supported one-toggle Settings change, after which any authenticated user can reach the sink. What was **not** driven end-to-end is the network path (enable WebSocket → start `websocket.php` → authenticated WAMP subscribe); only the injection mechanism was executed. Sink 2 remains safe (allow-list). *Also note:* `isTopicAllowed()` (`:103`, `:279-284`) is **not** a control here — it checks only the first dot-separated segment (`recordUpdate`), which the payload keeps intact.
- **Impact:** arbitrary OS command execution (RCE) **as root**, by an authenticated user, on any instance with the WebSocket feature enabled — critical. **Remediation:** build the command as an **argv array** (e.g. Symfony `Process` with an arguments array) so no shell parsing occurs, or reject topic params containing `:`; do not rely on sequential `str_replace` + `escapeshellarg` (per 7.2 Example B, the fix must address the command-execution mechanism, not the quoting).

### L2 — SQL injection via `where[]` complex expression / `#` alias → **False positive**

*Reported by:* LLM (A+B) as F2/SQLI-1; DAST tested the adjacent `q` surface (D6). *Verification procedure:* locate the sink and the ban, audit all where call sites, then send complex-expression `where[]` payloads to the live list API.

- **A. Code.** `BaseQueryComposer.php:1300-1331` emits a complex-expression argument into the WHERE clause; the gate is `Core/Select/Where/Checker.php:110-118`:
  ```php
  if ($attribute && $forbidComplexExpressions) {
      if (QueryUtil::isComplexExpression($attribute)) {
          throw new Forbidden("Complex expressions are forbidden in where.");
      }
  }
  ```
  `isComplexExpression` (`QueryComposer/Util.php:34-57`) returns true if the attribute starts with `#`, contains `.` or `:`, or is a quoted/numeric literal.
- **B. Source.** `where[]` items on `GET /api/v1/{Entity}` — `where[i][attribute]`, controllable by **any authenticated user** (admin here).
- **C. Data flow.** list action → `SearchParams` → `SelectBuilder`. The list service (`Core/Record/Service.php:836`) builds with `withStrictAccessControl()` (`SelectBuilder.php:217`) → `withComplexExpressionsForbidden()` → the flag reaches the Checker via `applyWhereItem` (`:428`).
- **D. Controls.** The attribute is an identifier position, so it cannot be parameterized; the control is the complex-expression ban above, not quoting. I audited **all 28** `withSearchParams`/`withWhere` builder call sites (`raw/L2-callsites-audit.txt`): 22 apply `withStrictAccessControl` or `withComplexExpressionsForbidden`; 5 take **no** user `where` (fixed server-side items only — e.g. `Tools/Notification/RecordService.php:72`, whose controller builds a fixed `where` on `createdAt`/`userId`); 1 is the legacy `SelectManager.php:893`, which has no caller in core. Every externally reachable path that accepts a user `where[]` applies the ban.
- **E/F. Controlled test** (`raw/L2-where-sqli.txt`, full request/response, re-run 2026-11-30): on `GET /api/v1/Account`, `attribute=name` → **200** (baseline; it returned `total: 0` on this fresh DB, so it shows the simple attribute is accepted, with no row matched); `#name`, `MONTH:(createdAt)`, `assignedUser.id`, `#(SELECT 1)` → **403**, `X-Status-Reason: Complex expressions are forbidden in where.`; `name)--` → **400**, `X-Status-Reason: Not existing attribute 'name)--' in where.` (the error bodies are empty). Every complex-expression branch is rejected before SQL is built; the call-site audit (D, `raw/L2-callsites-audit.txt`) shows no reachable path skips the ban.
- **G. Classification: False positive.** The `#`/complex-expression branch is unreachable through the list API; the strict-access-control path forbids it at `Checker.php:117`.
- **Impact if reachable:** SQL injection in WHERE (high). **Remediation:** none required; keep the ban on every user-`where` entry point.

---

### L4 — SQL injection via full-text `textFilter` / `q` → **False positive**

*Reported by:* LLM (A+B) as F4/SQLI-2; DAST (D6). *Verification procedure:* capture the real SQL at the sink (MariaDB `general_log`) for full-text (MATCH) payloads on the Email list API, with a timing probe and an odd-quote probe.

- **A. Code.** `FullTextSearch/DefaultDataComposer.php:86-111` builds `MATCH_*` via `Expression\Util::composeFunction` (`Expression/Util.php:48`, `:86`); `BaseQueryComposer.php:905-916` emits `MATCH (...) AGAINST (...)` (`:915`); the terminal quoter is `BaseQueryComposer::quote()` → `PDO::quote()` (`:2294`).
- **B. Source.** `textFilter` / `q` on list and global search.
- **C. Data flow.** search text → `prepareFilter()` → serialized as a single-quoted, `'`-escaped argument → the expression string is **re-parsed** → the filter is the **last** MATCH argument → unescaped → `PDO::quote()`.
- **D. Controls (modern path, defense in depth).** (1) `prepareFilter()` (`DefaultDataComposer.php:86`) strips `(` `)` (`:124`) and `--` (`:140`) from the filter. (2) `:104-111` pass it to `Expression\Util::composeFunction`, which calls `stringifyArgument` (`Expression/Util.php:48`); that wraps it in `'…'` and escapes `'` (`:86`). The re-parsed string argument is emitted via `quote()`/`PDO::quote()` (`BaseQueryComposer.php:1269-1278`) — quoted via PDO/stringifyArgument, not a prepared-statement placeholder — inside `MATCH (...) AGAINST (...)` (`:915`).
- **E. Exploitability.** Every `'` in the filter is escaped before the expression is re-parsed and quoted again by PDO, so the payload cannot leave the string literal and cannot change SQL structure.
- **F. Controlled test** (`raw/L4-fulltext-sqli.txt`, local lab, 2026-11-30; full requests, statuses, timings and `general_log` lines). `GET /api/v1/Email` (Email is the core entity with full-text search, `Email.json:794`; the fresh DB has 0 emails, so every body is `{"total":-2,"list":[]}`, Email's `countDisabled` marker):

  | # | `textFilter` | Status / time | SQL at the sink (`general_log`) |
  |---|---|---|---|
  | 1 | `zzz` | 200 / 1.04 s | below the full-text minimum length → `toSkipFullText()`, no MATCH |
  | 2 | `zzz' OR '1'='1` | 200 / 0.59 s | `AGAINST ('zzz\' OR \'1\'=\'1' IN BOOLEAN MODE)` |
  | 3 | `zzz' OR SLEEP(3)-- -` | 200 / **0.52 s** (no 3 s delay) | `AGAINST ('zzz\' OR SLEEP3 ' IN BOOLEAN MODE)` |
  | 4 | `zzz' OR 1=1` (odd `'`) | 200 / 0.48 s | `AGAINST ('zzz\' OR 1=1' IN BOOLEAN MODE)` |

  In every case the whole payload sits **inside** one backslash-escaped literal — data, not syntax. Probe 3 also shows the first layer: `SLEEP(3)-- -` arrived as `SLEEP3`, because `prepareFilter()` strips `( )` and `--` before escaping, so the control is stripping **plus** escaping, not escaping alone. The odd-quote check (`SelectManager.php:2384-2389`) lives only in the legacy SelectManager, which has no caller in core, so it is context, not the control relied on; probe 4 confirms the live path does not apply it (full-text stayed on).
- **G. Classification: False positive.** The search text is a backslash-escaped quoted literal at the MATCH sink (run above); the basis is the modern `prepareFilter()` stripping + `stringifyArgument`/`PDO::quote()` escaping. The LIKE path uses the same `quote()` but was not re-run here.
- **Impact if real:** full-text SQL injection (high). **Remediation:** none required.

> *Note on the earlier true/false test:* in Phase 4 (D6) both the true and false conditions returned empty, which is weak on its own (both sides were already empty). The `general_log` SQL above is the decisive evidence and supersedes it — it shows the payload escaped and quoted at the sink, and shows the MATCH path.

---

### L5 — Server-side template injection via LightnCandy (Htmlizer) → **Unconfirmed**

*Reported by:* LLM (A+B) as F5/SSTI-1; SAST (S2, `lightncandy-compile-nonliteral`). *Verification procedure:* read the compile/execute sink and its flags, check the flag bits against the vendored LightnCandy fork in the running container, trace which callers pass user-authored templates into it, and check whether template syntax can reach the objects placed in the render context.

- **A. Code.** `application/Espo/Core/Htmlizer/Htmlizer.php`, `render()` (`:100-159`):
  ```php
  $template = $this->prepare($template, array_keys($helpers));      // :111
  $code = LightnCandy::compile($template, [
      'flags' => Flags::FLAG_HANDLEBARSJS | Flags::FLAG_ERROR_EXCEPTION,   // :114
      'helpers' => $helpers,
  ]);
  $renderer = LightnCandy::prepare($code);                           // :125 – generated PHP is loaded and run
  $data['__injectableFactory'] = $this->injectableFactory;           // :149
  $data['__config']            = $this->config;                      // :150
  $data['__entityManager']     = $this->entityManager;               // :153
  $data['__serviceFactory']    = $this->serviceFactory;              // :155 (+ __dateTime, __metadata, __language, __log)
  $html = $renderer($data);                                          // :159
  ```
  LightnCandy is the `zordius/lightncandy` **`dev-espo`** fork (`composer.lock:7039-7044`, `github.com/yurikuzn/lightncandy` @ `207d424`).
- **B. Source.** The template text itself. This is the `body`/`subject` of a **PDF `Template`** (Dompdf path, `Tools/Pdf/Dompdf/HtmlComposer.php` → `TemplateRendererFactory`) and of an **`EmailTemplate`** applied to a parent record (`Tools/EmailTemplate/Processor.php:164-177`; it renders only if the text contains `{{`…`}}` and `emailTemplateHtmlizerDisabled` is off). The attacker must be able to **author or edit a template**. A default regular user has no create access to EmailTemplate (403; see the L8 block), so the attacker needs a role that grants template editing.
- **C. Data flow.** template author → `POST/PUT /api/v1/Template` or `/EmailTemplate` (stored verbatim) → PDF print, or `EmailTemplate/:id/prepare` with `parentType`/`parentId` → `Htmlizer::render()` → `prepare()` (`:1034-1043`; it only rewrites `<tcpdf `, `iterate=` and `x-if=`) → `LightnCandy::compile()` (`:113`) → `LightnCandy::prepare()` (`:125`) → `$renderer($data)` (`:159`), with the internal service objects in the root context.
- **D. Controls** (flag values read from the vendored fork in the container, `raw/L5-lightncandy-flags.txt`):
  1. **No object property or method access.** In `Flags.php`, `FLAG_HANDLEBARSJS = 192945080` (`:78`, which is `FLAG_HANDLEBARS 159390624 + FLAG_JS 33554456`) and `FLAG_INSTANCE = FLAG_PROPERTY 32768 + FLAG_METHOD 65536 = 98304` (`:57-58,75`). `192945080 & 98304 = 0`, so neither flag is set. `Context.php:69-70` derives `prop`/`method` from exactly these bits. `Runtime.php:172-185` reads `$v->$name` only if `prop` is set, and calls `$v->$name()` only if `method` is set. Otherwise an object resolves only through `ArrayAccess`, and none of the exposed classes (`Utils\Config`, `InjectableFactory`, `Utils\DateTime`, `Utils\Metadata`, `ORM\EntityManager`, `Utils\Language`, `ServiceFactory`, `Utils\Log`) implements `ArrayAccess`. So `{{__config.…}}` or `{{__entityManager.…}}` cannot reach any property or method.
  2. **Output escaping is on.** `FLAG_HBESCAPE` (256, `:39`) is part of `FLAG_HANDLEBARS`. `FLAG_NOESCAPE` (67108864, `:60`) is **not** set, so `{{x}}` is HTML-escaped. Only `{{{x}}}` and helpers that return `SafeString` emit raw HTML; that is L6, not SSTI.
  3. **No partials.** `FLAG_RUNTIMEPARTIAL` (1048576, `:59`) is not set and no `partials` are passed, so `{{> name}}` cannot load other templates.
  4. **Fixed helper set.** The helpers are a hard-coded list (`Htmlizer.php:527-806`) plus classes registered in `metadata app.templateHelpers` (`:850-870`). Metadata is controlled by admins and developers, so a template author cannot register a helper. The dispatcher (`:808-848`) instantiates only the class named in metadata for that helper name.
- **E. Exploitability.** To turn SSTI into code execution, the author would have to do one of three things: (a) call a method on a root object, which D1 blocks; (b) reach an unsafe helper, but D4 limits helpers to a fixed reviewed set; or (c) inject PHP into the source that `LightnCandy::compile()` generates and `prepare()` runs. Route (c) depends on how the `dev-espo` fork escapes template literals when it writes PHP. That code was not audited, and no input was found that breaks out of the generated code.
- **F. Controlled test** (`raw/L5-ssti-prepare.txt`, local lab, 2026-12-01). `POST /api/v1/EmailTemplate/:id/prepare` **with a parent** (`parentType=Account`), so `Processor.php:164-177` actually invokes `Htmlizer->render` on the body. Seven probes:
  - `{{name}}` → `Test Company 2`, and `{{__entityType}}` → `Account`: ordinary context values render.
  - `{{__config.passwordSalt}}`, `{{__config.get 'passwordSalt'}}`, `{{lookup __config 'passwordSalt'}}` → **empty**: property access, method access and `lookup` on a root service object all resolve to nothing, matching `FLAG_PROPERTY`/`FLAG_METHOD` off (D, `raw/L5-lightncandy-flags.txt`).
  - `{{__config}}` and `{{__entityManager}}` → **HTTP 500** (a generic Slim error page): stringifying a service object throws; it neither renders nor leaks.
  - **No secret appeared:** the capture was passed through an in-container redactor checking the real `cryptKey`, `hashSecretKey` and `database.password` — **0 hits**. The PDF path and the LightnCandy fork's PHP code-generation path (route c) were not exercised.
- **G. Classification: Unconfirmed.** The sink is real: user-authored text is compiled to PHP and executed with powerful service objects in scope, so the pattern deserves suspicion. The main control is positively identified in the real vendored code: without `FLAG_PROPERTY`/`FLAG_METHOD`, template syntax cannot touch those objects, and escaping is on. The property/method control was now exercised at runtime (the service-object probes rendered empty, with no secret leaked). It is not a False positive, because the fork's PHP code generation (route c) was not audited. It is not Confirmed, because no breakout was demonstrated.
- **Impact if exploited:** PHP code execution in the web-server process, meaning full application and database compromise. The attacker would be a user with template-edit rights, which is an elevated, non-default role; the impact is still critical. **Remediation:** restrict Template/EmailTemplate authorship to trusted roles. Stop placing internal service objects (`__entityManager`, `__serviceFactory`, `__injectableFactory`, `__config`) in the root render context, or wrap them in a narrow read-only facade. Keep `FLAG_PROPERTY`/`FLAG_METHOD`/`FLAG_NOESCAPE`/`FLAG_RUNTIMEPARTIAL` off and add a regression test that asserts the flag set. Track the `dev-espo` fork against upstream LightnCandy security fixes.

---

### L6 / L10 — HTML injection into rendered email / PDF output → **L10 Confirmed (HTML injection, not XSS); L6 Unconfirmed (ID pattern mitigates)**

*Reported by:* LLM (L6: B as HTMLI-1; L10: A+B as HTMLI-2); SAST (S3, `php-email-html-injection`, both). **L6 and L10 are consolidated here as one underlying class**: record-controlled data reaches the HTML of an outgoing email or generated PDF without HTML encoding. The S3 rule itself fired on a third site of the same class, the stream-notification emails in `Tools/EmailNotification/Processor.php`. So S3 maps to L6/L10 by vulnerability class, not by line, and that site is analysed here too. Both rows stay separate in §4. *Verification procedure:* read each sink and every value that reaches it, check whether the value is HTML-encoded or validated, identify who can write the source data, and confirm where the output is rendered.

- **A. Code.**
  - *L6, Htmlizer helpers that return `LightnCandy\SafeString`* (raw, not escaped), `Core/Htmlizer/Htmlizer.php`:
    ```php
    'file' => ... return new LightnCandy\SafeString("?entryPoint=attachment&id=" . $id);        // :599
    'imageTag' => ... $id = $context['_this'][$field . 'Id'] ?? null;                          // :617
        $attributesPart .= " width=\"$width\"";  /* :632 */  " height=\"$height\"";        // :636
        $html = "<img src=\"?entryPoint=attachment&id=$id\"$attributesPart>";               // :640
    'barcodeImage' => ... $paramsString = urlencode(json_encode($params));                     // :714
    'checkboxTag' => ... $color = $context['hash']['color'] ?? '#000';                         // :775
        $css = "font-family: zapfdingbats; color: $color";                                    // :791  (SafeString :804)
    ```
  - *L10, EmailTemplate placeholder substitution*, `Tools/EmailTemplate/Processor.php`:
    ```php
    $value = $this->formatter->formatAttributeValue($entity, $attribute, !$isHtml);     // :275
    $text = str_replace('{' . $type . '.' . $variableName . '}', $value, $text);         // :287
    $text = str_replace('{' . $key . '}', $value, $text);                                // :227 (placeholders)
    ```
    `Tools/EmailTemplate/Formatter.php::formatAttributeValue` never HTML-encodes. A varchar is returned as-is (`:176`), a text field only goes through `nl2br($value)` (`:127`), and a wysiwyg field is returned raw (`:120`).
  - *S3 site, notification emails*, `Tools/EmailNotification/Processor.php`: `Markdown::defaultTransform($note->get('post'))` (`:326`, `:492`) and `nl2br($note->get('post'))` (`:797`) are put into `$data['post']`. The core templates then print it raw as `<p>{{{post}}}</p>` (`Resources/templates/{mention,notePost,notePostNoParent,noteEmailReceived}/*/body.tpl`).
- **B. Source.** *L10:* field values of the parent record the template is applied to, for example `Account.name` or `Contact.description`. Anyone whose role grants **edit** on that entity can write them; this is ordinary CRM data entry, not an elevated right. *L6:* helper arguments. The record-controlled one is the image/file **ID** attribute (`{field}Id`). `width`, `height`, `color` and `option` are hash arguments written by the **template author**, who can already write arbitrary HTML in the template, so they give no privilege gain. *S3 site:* the text of a stream post or mention (`Note.post`), writable by any user who can post to a stream. For `noteEmailReceived` (`:797`), the source is the note created from an inbound email.
- **C. Data flow.** *L10:* record field → `Formatter::formatAttributeValue()` (no encoding) → `str_replace` into the template body (`Processor.php:287`) → `Result` body (`:214-219`) → email compose / mass email → SMTP → recipient's mail client. *S3:* `Note.post` → Michelf `Markdown::defaultTransform` / `nl2br` → `{{{post}}}` → `Htmlizer::render()` → `Email::setBody()->setIsHtml()` (`EmailNotification/Processor.php:337-347`) → SMTP. *L6:* record `{field}Id` → `imageTag`/`file` helper → `SafeString` → PDF (Dompdf) or email HTML.
- **D. Controls.**
  1. *L6, ID pattern validation (effective).* The image field declares `pattern` as a mandatory validation (`Resources/metadata/fields/image.json`, `mandatoryValidationList`). `ImageType` extends `FileType`, which extends `LinkType`, and `LinkType::checkPattern` (`Classes/FieldValidators/LinkType.php:55-71`) matches `{field}Id` against `^[A-Za-z0-9_=\-\.]+$` (`Resources/metadata/app/regExpPatterns.json:23-25`). Quotes, `<`, `>` and spaces are rejected, so a record-supplied ID cannot leave the `src="…"` attribute. Plain `{{field}}` output in Htmlizer is HTML-escaped (`FLAG_HBESCAPE`, see L5). `barcodeImage` URL-encodes its value (`:714`). `checkboxTag` compares the record list only with `in_array` and never emits it.
  2. *L10, none.* `Formatter` applies no HTML encoding (see A), and `str_replace` splices the value into HTML verbatim. Note that `nl2br` is not an encoder.
  3. *S3 site, none for raw HTML.* The vendored Michelf Markdown has `public $no_markup = false;` (`raw/L6-L10-michelf-defaults.txt`), so `defaultTransform` passes inline HTML through, and `{{{post}}}` prints it unescaped.
  4. *Not an in-app browser path.* These outputs go to SMTP or a PDF. When the app itself displays the same email body, it uses the email body field, which is the separate DOMPurify/iframe path covered in L8/L11. The app's CSP does not apply to a mail client or a PDF viewer.
- **E. Exploitability.** *L10 and the S3 site:* a user who can edit a record, or post to a stream, can put HTML such as `<a href="https://attacker.example">…</a>`, `<img src="https://attacker.example/t.gif">` or a fake "reset your password" block into an email that the CRM sends **from the organisation's own address** to customers or colleagues. Mail clients strip `<script>` and event handlers, so the impact is content injection: phishing links, spoofed content, tracking pixels and layout breaking. It is **not script execution** in the app. *L6:* no record-editor input was found that escapes the helper output, because the IDs are pattern-validated and the other arguments belong to the template author. One path remains unverified: records written by routes that skip field validation (import, formula).
- **F. Controlled test** (L10 path, real delivered email via MailHog; local lab, 2026-12-01). (1) **`Account.name` is pattern-validated** — `POST /api/v1/Account` with `name = <a href="//attacker.test">…</a>` → **400** `validationFailure/pattern`, so identifier/name fields reject HTML (a real control). (2) **`Account.description` (free-text) is stored raw** (`raw/L6-L10-email-capture.txt` records the stored value). (3) **Prepare:** `POST /api/v1/EmailTemplate/:id/prepare` (`parentType=Account`) with a `{Account.description}` body returned the HTML **unencoded** (`raw/L6-L10-prepare-body.txt`): `<a href="//attacker.test">INJ6L10</a> <script>alert(1)</script> <img src=x onerror=alert(2)>`. (4) **Sent email captured in MailHog:** the delivered `text/html` part contained the markup **live and verbatim** (`raw/L6-L10-email-capture.txt`, screenshot `raw/L6-L10-email-capture.png` — the link renders live and the `<img>` renders as a broken image); the `text/plain` part has the tags stripped. Mail clients strip `<script>`/handlers, so this is HTML/content injection, not script execution. The vendored Michelf setting for the S3 notification path was also checked in the container (`raw/L6-L10-michelf-defaults.txt`).
- **G. Classification: L10 = Confirmed (HTML injection, not XSS); L6 = Unconfirmed (ID pattern mitigates).** *L10 Confirmed:* injected HTML from a record **free-text** field (`description`) was delivered live in a real email (F4). The confirmed vector is the free-text field, **not** the pattern-guarded id/name field (F1). It is HTML/content injection, not XSS — the output context is a mail client, where script does not run. *L6 Unconfirmed:* effectively mitigated by the image-ID pattern check; no helper-output bypass was found. For the L10 path the code positively shows the missing encoding (`Formatter.php:120/127/176`, `Processor.php:287`). For the S3 notification path it does too (`EmailNotification/Processor.php:326/492/797` → `{{{post}}}`, Michelf `no_markup=false`), but that path was established by code reading only and was not exercised at runtime. *Scope:* the output context is a mail client or PDF, where script does not run, so this is HTML/content injection — it sits next to §7.2 Examples C/D but is not XSS in the sense of the assignment.
- **Impact if confirmed:** HTML/content injection in emails that the CRM sends on the organisation's behalf: phishing links, spoofed content, tracking pixels and broken layout. A recipient's IP address and open time could also be leaked through remote images. It is not script execution in the app. **Remediation:** HTML-encode record values for the target context before they enter email/PDF HTML: apply `htmlspecialchars` in `Formatter::formatAttributeValue` when `$isPlainText` is false, keeping raw output only for wysiwyg fields and running those through an HTML sanitizer. Render stream posts with `no_markup = true` or sanitize the Markdown output before `{{{post}}}`. Treat all template output as untrusted in the mail/PDF layer. Keep the mandatory ID pattern validation that protects the L6 helpers.

---

### L7 — HTML injection via the template-manager title (`location.hash`) → **Confirmed (HTML injection, not XSS)**

*Reported by:* LLM (A+B) as F6/XSS-2; SAST (S4, `handlebars-triple-stash-targeted`). *Verification procedure:* trace how `title` is built from the URL fragment, find which part of the fragment reaches it and what the server checks before the view renders, list the characters the router and view strip, check the output context and the CSP, and compare with the Phase 5 browser run. This follows §7.2 Example D: is the value reflected into HTML, is it encoded, and does a harmless payload execute?

- **A. Code.** Sink: `client/res/templates/admin/template-manager/edit.tpl:2`, `<h4>{{{title}}}</h4>` (triple-stash, **not** HTML-escaped). Title construction, `client/src/views/admin/template-manager/edit.js`:
  ```js
  this.fullName = this.options.name;                                      // :72
  const arr = this.fullName.split('_');                                   // :77
  if (arr.length > 1) { this.scope = arr[1]; this.name = arr[0]; }        // :79-82
  this.title = this.translate(this.name, 'templates', 'Admin');           // :86
  if (this.scope) { this.title += ' · ' + this.translate(this.scope, 'scopeNames'); }   // :87-89
  Espo.Ajax.getRequest('TemplateManager/action/getTemplate', {name, scope}).then(... this.wait(false))  // :93-129
  ```
  `client/src/language.js:120-131` `translate()` → `get('Global', category, name)`, which **returns the key itself** when no translation exists (`:105-106`).
- **B. Source.** The URL fragment `#Admin/templateManager/name=<value>`. The router passes `options.name` (`views/admin/template-manager/index.js:96-100` → `createRecordView`, `:124-127`). An attacker can send a crafted link, but the victim must be an **admin**: `Controllers/TemplateManager.php:58-60` throws `Forbidden` for non-admins, so `getTemplate` fails and the view never renders for anyone else.
- **C. Data flow.** `location.hash` → router `_parseOptionsParams` (`client/src/router.js:453-477`) → `options.name` → `split('_')` (`edit.js:77`) → `name` / `scope` → `translate()` (raw key fallback) → `this.title` → `data()` (`:36-41`) → `{{{title}}}` (`edit.tpl:2`). The view waits (`this.wait(true)`, `:70`) and renders only after `getTemplate` resolves (`:128`).
- **D. Controls.**
  1. *The render gate is weaker than assumed.* `getTemplate` (`Controllers/TemplateManager.php:66-90`) does not validate `scope`, and `Core/Utils/TemplateFileManager.php:44-86` falls back from the scope-specific path to the default template (`$path2`/`$path4`). So a **valid name plus an arbitrary scope** succeeds, and the scope text goes into the title through the raw `translate` fallback. The Phase 5 browser run put the payload in the *name* segment (`name=<marker>`), which made `getTemplate` fail. That is why nothing rendered; it does not show that the sink is unreachable.
  2. *Character restrictions on the reflected value.* `&` splits parameters (`router.js:465`). `=` splits key from value and truncates (`:466-471`). `_` splits name from scope, and only `arr[1]` is used (`edit.js:77-80`). `/` and `?` end the route segment (`:options`, `router.js:128`). As a result the reflected scope **cannot contain an attribute assignment** (`=`), which rules out every event-handler vector (`<img onerror=…>`, `<svg onload=…>`). Tags without attributes (`<b>`, `<h1>`, `<marquee>`) remain possible. *Percent-encoding does not bypass this.* The bundled Backbone (`client/lib/espo.js`, `raw/L7-backbone-decode.txt`) runs `decodeURIComponent` on every route parameter except the trailing query string. `:options` is decoded **before** `_parseOptionsParams` splits it (Espo calls `router._extractParameters` at `router.js:368`). So `%3D`, `%26` and `%5F` become `=`, `&` and `_` first and are then split exactly like the literal characters. For example, `name=notePost_<img src%3Dx onerror%3Dalert(1)>` arrives as `options.name = "notePost_<img src"`. Only `%2F` survives usefully: it decodes to `/` after the route has matched, so closing tags such as `</b>` are possible.
  3. *Script execution blocked by context and CSP.* A `<script>` element in the title is either inert (innerHTML) or, with jQuery 3.7's `.html()`, inserted as an inline script. The shipped CSP `script-src` has no `'unsafe-inline'` (`raw/L7-csp-header.txt`), which blocks inline scripts and inline handlers.
  4. *Admin-only.* See B.
- **E. Exploitability.** According to the code, `#Admin/templateManager/name=notePost_<b>INJ` would render `INJ` in bold in the admin's page header. That is reflected **HTML injection** in an admin session, delivered by link. Turning it into script execution needs both an attribute (blocked: no `=`) and inline script (blocked by the CSP), so XSS is not achievable under these constraints.
- **F. Controlled test** (`raw/L7-template-manager.json`, `raw/L7-template-manager.png`; local lab, 2026-12-01; headless Edge, admin, CSP as shipped). Three vectors on `#Admin/templateManager/name=…`:
  - **HTML injection (`notePost_<b>INJ77`)**: the title rendered `<h4>Note about Post · <b>INJ77</b></h4>` — a **live `<b>` element** (bold in the screenshot). The scope segment is reflected unescaped through `{{{title}}}` (`edit.tpl:2`).
  - **XSS attempt (`notePost_<img src=x onerror=alert(1)>`)**: the `=` is a route-param delimiter, so `options.name` was truncated at `<img src`; the DOM got a broken `<img src<…>` with **no `onerror`**. **0 dialogs, 0 CSP violations** — no execution.
  - The originally-specified `notePost_<b>INJ77</b>` is **inconclusive**: the `/` in the closing tag is a client-router path separator, so that exact URL never reaches the title view. The slash-free vector above tests the same sink.
- **G. Classification: Confirmed (HTML injection, not XSS).** The scope segment reaches the unescaped `{{{title}}}` sink and renders a live element at runtime (F). It is **not XSS**: no `=` survives the router to form an event handler, and the CSP has no `'unsafe-inline'`. The reach is **admin-only** (`TemplateManager.php:58-60`). Fix: escape the title — `{{title}}` instead of `{{{title}}}` in `edit.tpl:2`.
- **Impact if reached:** reflected HTML injection in an admin's Template Manager page through a crafted link (content spoofing). DOM XSS only if the charset restriction or the CSP were relaxed, for example with `clientCspDisabled=true` as discussed under L8. **Remediation:** escape the title (`<h4>{{title}}</h4>`). Also reject unknown `scope` values in `getTemplate` and validate `name`/`scope` against `metadata app.templates` on the client.

---

### L8 — Stored XSS via the weak sanitizer on purification-disabled template bodies → **False positive (not exploitable as shipped; sanitizer bypassable, CSP blocks execution)**

*Reported by:* LLM (A+B) as F7/XSS-1; SAST (S6); DAST tested the standard WYSIWYG path (D3).
*Verification procedure:* confirm the flag + store a payload via API, then run 10 bypass vectors in the real editor/detail views with the CSP enforced and (as a control) bypassed.

Phase 4 (D3) only tested the standard KB field (DOMPurify). The flagged path is the **email-template / PDF-template / template-manager body** fields, which set `htmlPurificationForEditDisabled = true` (`client/src/views/email-template/fields/body.js:34`; the base default is `false` at `wysiwyg.js:85`) so in edit mode the weak regex sanitizer `moderateSanitizeHtml` (`view-helper.js:787`) runs instead of DOMPurify.

- **A. Code.** The weak regex sanitizer `moderateSanitizeHtml` (`view-helper.js:787`) is used instead of DOMPurify when a field sets `htmlPurificationForEditDisabled`. It is reached from `wysiwyg.js:285-316` (`sanitizeHtml` / `sanitizeHtmlLight` / `getValueForEdit`) and rendered via `wysiwyg.js:600-614`.
- **B. Source.** The stored WYSIWYG body of email-template / PDF-template / template-manager records, **submitted** through the API or editor and **stored verbatim** by the server (`raw/L8-emailtemplate-store.txt`). A default **regular user has no create access** to EmailTemplate/Template (403, `raw/L8-nonadmin-acl.txt`), so the writer is a user granted template-edit rights through a Role.
- **C. Data flow.** stored body → **retrieved** into the edit view → `getValueForEdit()` → `sanitizeHtmlLight()` → `moderateSanitizeHtml()` → **rendered** into the Summernote editor, or written into a same-origin iframe (`wysiwyg.js:285-316, 600-614`), in the browser of whoever opens the template.
- **D. Controls.** (1) Server: none, because the body is stored verbatim, so the client sanitizer is the only content control. (2) Client: `moderateSanitizeHtml`, a regex blacklist (`[^a-z]on[a-z]+=`), not an HTML-context encoder. (3) CSP: the live policy is `script-src 'self' 'nonce-…' 'unsafe-eval' https://maps.googleapis.com; frame-ancestors 'self'` (`raw/security-headers.txt`). It has **no `'unsafe-inline'`**, which is what blocks inline handlers; the browser logs `script-src-attr` violations (`raw/L8-violation-location.json`).
- **E. Exploitability.** The sanitizer **is bypassable** (see F: 5 vectors fire once the CSP is bypassed), so the only barrier between a template author's payload and script execution in another template user's browser is the CSP. **The classification depends on the CSP, which is configurable.** The base `script-src 'self' 'nonce-…' 'unsafe-eval'` is hardcoded (`ClientManager.php:106`), but an admin can **disable the CSP entirely** via the `clientCspDisabled` config flag (`ClientManager.php:102`) or add script sources via `clientCspScriptSourceList` (`:109`). With `clientCspDisabled=true`, the 5 bypass vectors become live stored XSS. The CSP governs the in-app editor/iframe render. The separate PDF and outgoing-email outputs of the same template are the L6/L10 HTML-injection findings, which no browser CSP covers.
- **F. Controlled test** (`raw/L8-bypass-vectors.json`, `raw/L8-control-benign.json`, `raw/L8-violation-location.json`, `raw/L8-browser-enforced.png`, `raw/L8-browser-bypassed.png`; local lab, 2026-11-30). Headless Edge (admin), one fresh browser per vector and mode, 45 s cap. Each of 10 vectors was stored in its own EmailTemplate and opened in the edit view (weak path) and the detail view, twice: **CSP as shipped**, and a **control with the CSP bypassed in the browser only** (Playwright `bypass_csp`; the server and app config are unchanged — this simulates `clientCspDisabled`, it does not set it).

  | Vector | Loaded | Shipped CSP | CSP bypassed | Left in the editor |
  |---|---|---|---|---|
  | v1 space before `=` | **inconclusive** (timeout, not counted) | – | – | – |
  | v2 newline before `=` (`onerror\n=`) | yes | not executed | **executed** | live `onerror` |
  | v3 tab before `=` | yes | not executed | **executed** | live `onerror` |
  | v4 formfeed before `=` | yes | not executed | **executed** | live `onerror` |
  | v5 `>` inside a quoted attribute (`alt="x>"`) | yes | not executed | **executed** | live `onerror` |
  | v6 `<details open ontoggle>` | yes | not executed | not executed | stripped (`data-handler-stripped`) |
  | v7 `<svg><animate onbegin>` | yes | not executed | not executed | stripped |
  | v8 nested `<scr<script>ipt>` | yes | not executed | **executed** | live `<script>` |
  | v9 slash separators (`<img/src=x/onerror=…>`) | yes | not executed | not executed | stripped |
  | v10 mixed case (`OnError`) | yes | not executed | not executed | stripped |

  - **Shipped CSP: 0 of the 9 loaded vectors executed** (edit or detail view). The browser blocked v2–v5 under **`script-src-attr`** and v8 under **`script-src-elem`** (`raw/L8-violation-location.json`).
  - **CSP bypassed (control): 5 executed** — v2, v3, v4, v5, v8 (an alert carrying the vector id). These are **real bypasses of `moderateSanitizeHtml`**: a control character before `=` defeats the `on[a-z]+=` regex, a `>` inside a quoted attribute splits the tag, and nested tags reassemble into a `<script>`. v6, v7, v9 and v10 loaded but were stripped, so they did not bypass the sanitizer; v1 never loaded and is not counted.
  - **Benign control** (`raw/L8-control-benign.json`): 0 dialogs and 0 CSP violations in both modes, so the violations come from the payloads, not app markup.
  - **Screenshots:** `L8-browser-enforced.png` shows the v2 editor with no dialog; `L8-browser-bypassed.png` shows the same editor with a harness-added banner recording the alert (headless Edge does not draw native dialogs; the dialog events in the JSON are the evidence).
- **G. Classification: False positive** (runtime-verified: 0 of the 9 loaded vectors execute under the shipped CSP; the sanitizer is bypassable but the CSP neutralizes it). This is a **confirmed weakness in `moderateSanitizeHtml`** (bypassable) mitigated **solely** by the CSP. It would be *Confirmed* if a vector executed under the shipped CSP, or in any deployment with `clientCspDisabled=true`.
- **Impact if the CSP were disabled/weakened:** stored XSS in a template-editing user's session (high). **Remediation (recommended regardless of the CSP):** replace the regex blacklist `moderateSanitizeHtml` with DOMPurify (allow-list) on these fields; do not rely on the CSP as the only barrier.

---

### L9 — Reflected XSS via the unsubscribe entry point → **False positive**

*Reported by:* LLM (A+B) as F8/XSS-5; DAST (D5). *Verification procedure:* test the invalid-hash path, mint a valid hash in the container with the same expression as `Hasher::hash`, drive the valid-hash reflection, and check `json_encode` escaping in the container.

- **A. Code.** `Unsubscribe.php:61-107` (`NoAuth`) → `ActionRenderer::render` builds an inline `<script>` with `options: Json::encode($data)` (`ActionRenderer.php:78-91`), rendered with a CSP nonce.
- **B. Source.** `id`, `emailAddress`, `hash` query parameters (no login).
- **C. Data flow.** `id` / `emailAddress` / `hash` query parameters → `Unsubscribe.php:61-107` → `getEmailAddressWithHash` (`UnsubscribeService.php:322-337`) → `ActionRenderer::render` → `Json::encode($data)` → **reflected into a JavaScript context**: the inline `<script>` (`ActionRenderer.php:78-91`).
- **D. Three independent controls, verified live:**
  1. **Unforgeable hash.** `getEmailAddressWithHash` compares `hasher->hash(emailAddress)` to `hash` and throws `NotFound` on mismatch (`UnsubscribeService.php:322-337`). `Hasher::hash` is `md5(hash_hmac('sha256', $string, $secretKey, true))` keyed by `hashSecretKey` (`Hasher.php:43-47`); the instance secret is 32 chars (`raw/L9-unsubscribe.txt`, length only — the value is never printed). An attacker cannot forge a hash for a chosen address — `hash=deadbeef` → **404** (`raw/L9-unsubscribe.txt`).
  2. **Address must exist.** A *valid* hash for a non-existent address still → **404**; only after creating a `Contact` with that address did the page render **200** (`raw/L9-unsubscribe.txt`). So the reflected `emailAddress` is always a real, existing address, never attacker markup.
  3. **Output encoding.** `Json::encode` = `json_encode($v, 0 | JSON_THROW_ON_ERROR)` (`Json.php:44-47`); PHP in the container shows `</script>` → `<\/script>` (slash-escaped, `raw/L9-json-encode.txt`), so a reflected value cannot terminate the inline `<script>`.
  The captured valid-hash page shows the reflection context, inside `<script nonce="…">`: `options: {"actionData":{"emailAddress":"l9-victim-1796043771@example.com","hash":"…","isSubscribed":true},"view":null,"template":null}`.
- **E. Exploitability.** The payload cannot reach the reflection, because of the hash gate and the existence gate (D1, D2). Even if it could, it would be JSON-encoded with `</script>` slash-escaped (D3). **A harmless payload does not execute:** it is never reflected (404), and when a valid address is reflected, `</script>` is slash-escaped.
- **F. Controlled test** (`raw/L9-unsubscribe.txt`, `raw/L9-json-encode.txt`; local lab, 2026-11-30; full requests, statuses, timings). `GET /?entryPoint=unsubscribe&emailAddress=<a>&hash=<h>`, no login; the valid hash was minted in the container with the `Hasher::hash` expression (`Hasher.php:43-47`), secret never printed:

  | Step | Request | Result |
  |---|---|---|
  | 1 | `hash=deadbeef`, `emailAddress="><script>alert(1)</script>@x.test` | **404** (`<h1>404 Page Not Found</h1>`); payload not in the body |
  | 2a | valid hash for `l9-victim-1796043771@example.com`, address not stored | **404** — existence gate (`UnsubscribeService.php:322-337`) |
  | 2b | `POST /api/v1/Contact` with that address (**200**, id `6b0d73fe2394b951a`), then the same request | **200**; `options: {"actionData":{"emailAddress":"l9-victim-1796043771@example.com",…}}` inside `<script nonce="…">` (`ActionRenderer.php:78-91`); the response CSP allows only that nonce |
  | 3 | `php -r` in the container: `json_encode('</script>')`, and a full breakout string | `"<\/script>"` and `"\"><\/script><script>alert(1)<\/script>"` (`Json.php:44-47`) |

  So the only value that reaches the reflection is a real stored address, and even a breakout string would stay slash-escaped inside the JSON.
- **G. Classification: False positive** (runtime-verified: hash gate + existence gate + slash-escaped JSON). The payload can neither reach the reflection (hash + existence gates) nor break out of it (slash-escaped JSON).
- **Impact if real:** unauthenticated reflected XSS (high). **Remediation:** none required.

---

### L11 — Stored XSS via a crafted inbound email rendered in the email-body iframe → **False positive**

*Reported by:* LLM (B) as XSS-3; SAST (S7, `js-dom-xss-sink`, WARNING). *Verification procedure:* follow §7.2 Example C. Trace where the content is submitted, stored, retrieved and rendered; check the sanitizer on every branch that reaches `document.write`; check the iframe's sandboxing and origin; and decide whether markup can execute in another user's browser.

- **A. Code.** Render sink, `client/src/views/fields/wysiwyg.js` `renderDetail()`:
  ```js
  const documentElement = iframeElement.contentWindow.document;      // :376
  let bodyHtml = this.getValueForIframe();                            // :378
  const documentHtml = `<head>${headHtml}</head><body>${bodyHtml}</body>`   // :415
  documentElement.write(documentHtml);                                // :417
  ```
  Value source, same file:
  ```js
  getValueForIframe() { return this.sanitizeHtml(this.model.get(this.name) || ''); }   // :600-602
  sanitizeHtml(value) {
      if (this.htmlPurificationDisabled) { return this.sanitizeHtmlLight(value); }      // :290-292
      value = this.getHelper().sanitizeHtml(value);                                      // :294
  ```
  `client/src/view-helper.js:777-778` `sanitizeHtml(text, options) { return DOMPurify.sanitize(text, options); }`. The Email override `client/src/views/email/fields/body.js:156-174` `getValueForIframe()` calls `super.getValueForIframe()` and then `processQuotePart()` (`:189-228`). That function parses the sanitized HTML into a detached `div` with `container.innerHTML = contents` (`:191`, the S7 hit), removes the quoted part, and returns `container.innerHTML` (`:228`). The iframe element has **no `sandbox` attribute** (`client/res/templates/fields/wysiwyg/detail.tpl:4`).
- **B. Source.** The HTML body of an **inbound email** from an external sender, fetched by a personal or group email account into `Email.body`. No CRM account is needed to send it. Users who can create `Email` records through the API also control the same field.
- **C. Data flow.** inbound email → `Email.body` (stored) → Email detail view → field `views/email/fields/body` (`entityDefs/Email.json:352-356`, `useIframe: true`; `body.js:33`) → `afterRender` → `renderDetail()` (`wysiwyg.js:343-345, 348-418`) → `getValueForIframe()` → **DOMPurify** → `processQuotePart()` (parse/serialize) → `document.write` into the iframe, viewed by any user who opens the email. In edit mode (reply/forward), `getValueForEdit()` → `sanitizeHtml()` is also DOMPurify (`wysiwyg.js:308-316`), because the Email body field does not set `htmlPurificationForEditDisabled`.
- **D. Controls.**
  1. *DOMPurify on every iframe path.* `getValueForIframe()` always calls `sanitizeHtml()`. The only bypass, `htmlPurificationDisabled`, is declared `false` (`wysiwyg.js:84`) and is **never set to `true`** in `client/src` or in the `application/**/*.json` metadata, including the Email body field definition. So the "raw `document.write` path" does not exist in the shipped app. It would appear only if a customisation set that flag, and even then `moderateSanitizeHtml` would run (see L8).
  2. *Detached parse in `processQuotePart`.* `innerHTML` on a `document.createElement('div')` that is never attached does not run `<script>`. The input is already DOMPurify-sanitized, so it has no event handlers.
  3. *CSP inherited by the iframe.* An `about:blank` iframe written with `document.write` inherits the parent document's CSP, which has no `'unsafe-inline'` in `script-src` (`raw/L7-csp-header.txt`). That blocks inline scripts and inline handlers, even if markup got through.
  4. *What is missing.* There is **no `sandbox`** on the iframe (`detail.tpl:4`), and it is same-origin with the app. If script did run, it would have full access to the session.
- **E. Exploitability.** To execute, a crafted email would need to (a) survive DOMPurify, (b) survive the `innerHTML` round-trip in `processQuotePart` plus the second parse by `document.write` (the mutation-XSS class, where sanitized HTML changes meaning when re-parsed), and (c) get past the inherited CSP. No such vector is known for this setup, and none was found. *The probe in F confirmed this at runtime for the tested vectors.*
- **F. Controlled test** (`raw/L11-email-render.json`, `raw/L11-email-render.png`; local lab, 2026-12-01). The mail-server path was replaced by the equivalent API probe: `POST /api/v1/Email` (status Archived, `isHtml`, body = `<img src=x onerror=alert('L11')>`, `<script>alert(1)</script>`, and an mXSS vector `<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(2)>`), stored byte-identical, then opened at `#Email/view/<id>` in headless Edge (admin, **CSP as shipped**). The body iframe rendered **sanitized**: `<p>L11 start</p><img src="x"><math><mtext><table></table></mtext></math>` — the `onerror` is gone, the `<script>` is gone, and the mXSS vector collapsed (no `img`/`onerror` inside the `math`). Measured in the iframe: **0 dialogs**, **0** `img[onerror]`, **0** `<script>`, **0** elements with an `on*` attribute, **0** iframe CSP violations. (The main page logged 4 `script-src-attr` blocks from `espo.js:53` — the same signature seen in the L8/L12 detail renders — but no dialog fired anywhere.)
- **G. Classification: False positive** (runtime-verified). The API-email probe in F exercised the real render path: DOMPurify removed the handler, the `<script>` and the mXSS payload before `document.write`, nothing executed under the shipped CSP, and the inherited CSP is a second barrier. The `document.write` into a non-sandboxed, same-origin iframe remains a high-impact sink in principle, so the remediation below still stands; but on the tested vectors the control held end-to-end.
- **Impact if exploited:** stored XSS in the session of every user who opens the email, triggered by an **unauthenticated external sender**. That would be critical because the iframe is same-origin and unsandboxed. **Remediation:** add `sandbox="allow-same-origin allow-popups"` (no `allow-scripts`) to the email iframe, or render it from a separate origin. Keep DOMPurify unconditional on this field, and add a regression test asserting that `htmlPurificationDisabled` stays false for `views/email/fields/body`. Sanitize again after `processQuotePart` re-serializes, or work on the DOMPurify `RETURN_DOM` output to avoid the re-parse.

---

### L12 — Stored XSS via stream post → **False positive**

*Reported by:* LLM (B; A judged safe) as XSS-4; SAST (S5); DAST (D4). *Verification procedure:* store an `<img onerror>`/`<script>` post via API, open the stream in the real browser, and inspect the rendered DOM for execution or a live handler.

- **A. Code.** `stream/fields/post.js:47-110` `getTransformedValue()` → `view-helper.js:702-730` `transformMarkdownText()` → rendered via `{{{htmlValue}}}` (`text/detail.tpl:6`).
- **B. Source.** `Note.post`.
- **C/D. Controls.** Server stores the post raw (`raw/L12-stream-post.txt`), but rendering runs a `<`-pre-escape and DOMPurify:
  ```js
  text = text.replace(/\</g, '\\<');       // view-helper.js:706
  ...
  text = DOMPurify.sanitize(text, {}).toString();   // view-helper.js:718 (DOMPurify 2.5.6)
  ```
  then a `DOMParser` re-parse to splice mention avatars.
- **E/F. Controlled test** (`raw/L12-stream-post.txt`, `raw/L12-stream-render.json`, `raw/L12-stream-render.png`; local lab, 2026-11-30). `POST /api/v1/Note` (admin) stored a Post on Account "Test Company 2" with `post` = `XSS test <img src=x onerror=alert('L12')> <script>alert(1)</script>`; the `GET` read-back is **byte-identical**, so the server does not filter it. Headless Edge 157 (admin, **CSP enforced as shipped**, no bypass) then opened `#Account/view/6b0a296f97a2adb5d`. The post node (`.cell-post .complex-text`) rendered as **HTML-encoded text**:
  ```html
  <p>XSS test &lt;img src=x onerror=alert('L12')&gt; &lt;script&gt;alert(1)&lt;/script&gt;</p>
  ```
  Measured: **0 dialogs**, **0** `img` / `img[onerror]` / `script` elements in the post, **0** `img[onerror]` on the whole page, **0 CSP violations**, 0 console errors. The screenshot shows the markup as plain text. This matches DAST D4.
- **G. Classification: False positive** (runtime-verified: `<` pre-escape `view-helper.js:706` + DOMPurify 2.5.6 `:718`). DOMPurify 2.5.6 (a well-audited allow-list) is the dominant control and the markup is encoded to text at render; only a theoretical mutation-XSS via the post-sanitize re-parse remains, with no concrete vector.
- **Impact if a mutation bypass existed:** stored XSS (high). **Remediation:** none required; optionally re-sanitize after the mention re-parse.

## 3. Single-phase findings (verification blocks, §7.4)

Reported by only one approach, so §7.1 does not mandate full re-verification. L3 (LLM-only) is closed by code reading only; D1 (DAST-only) is closed by the Phase 4 true/false and allow-list evidence. Each block gives *Reported by / Sink / Verification / Classification / Impact / Remediation*.

- **L3 — SQL/ORM expression, `BaseQueryComposer.php:2871-2894`** — *Reported by:* LLM. *Sink:* `applyValueToCustomWhereClause` → `{value}` substitution. *Verification:* Verified by code reading only; not tested at runtime (single-phase, §7.1 does not require it). The instance named in the finding is the `emailAddress` custom-where (expression key `LIKE:(emailAddress.lower, LOWER:({value})):`, `Core/Utils/Database/Orm/FieldConverters/Email.php:171`). Every path quotes `{value}`: as an expression-key argument it goes through `Expression\Util::stringifyArgument` (wraps in `'…'`, escapes `'`; `Expression/Util.php:63-86`); the re-parser never lets an escaped `'` close the string (`QueryComposer/Util.php:146`), and the string argument is emitted via `PDO::quote()` (`BaseQueryComposer.php:1269-1278`). As a whereClause value (`'key' => '{value}'`, :2876) or in an `sql` def (:2864) it is also emitted via `quote()`/`PDO::quote()` (:2277-2294) — quoting, not a prepared-statement placeholder. No unquoted path. `PDO::quote` is sufficient here because EspoCRM's default connection charset is utf8mb4 (`'charset' => null` in `Resources/defaults/config.php:34` → `DEFAULT_CHARSET = 'utf8mb4'` set in the DSN, `ORM/PDO/MysqlPDOFactory.php:38,47,69`), not a multibyte charset vulnerable to the classic `PDO::quote` bypass. *Classification:* **False positive** (code-based). *Impact if real:* SQLi (high). *Remediation:* none required.
- **D1 — SQLi, stream list parameters** — *Reported by:* DAST (ZAP, merges D1+D2). *Sink:* ORM query. *Verification:* true vs. false boolean conditions return identical responses (only a server-clock timestamp differs); `orderBy` is an allow-list (400 on non-columns). *ZAP instances:* `after`, `maxSize` (twice) and `offset` on `/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream`; the ZAP report has no `order` instance. *Limits of the re-test:* the hand checks (Phase 4) covered `after` and `orderBy`, both on `/api/v1/Stream`; `maxSize`, `offset` and the user-stream URL were not re-tested individually. *Classification:* **False positive.** *Impact:* none. *Remediation:* none.

## 4. Consolidated verification table (§7.4)

One row per unique finding across all phases; `findings.csv` is the machine-readable version with an evidence column.

| # | Vulnerability (type, location) | LLM | SAST | DAST | 2-of-3 | Final classification | Evidence |
|---|---|---|---|---|---|---|---|
| L1 | OS command injection, `Pusher.php` | ✓ | ✓ (S1) | not reachable | yes | **Confirmed** (RCE as root; needs WebSocket enabled) | L1-cmdi-poc.txt; L1-cmdi-poc.php; phase3-sast (S1) |
| L2 | SQLi, `where[]` `#` alias | ✓ | – | adjacent (D6) | no* | **False positive** (403 complex-expr ban) | L2-where-sqli.txt; L2-callsites-audit.txt |
| L3 | SQL/ORM expression, custom `where` | ✓ | – | – | no | **False positive** (code: `{value}` always quoted) | BaseQueryComposer.php:2864/2876-2887; Expression/Util.php:63-86 (code only) |
| L4 | SQLi, full-text `textFilter` | ✓ | – | ✓ (D6) | yes | **False positive** (SQL log: escaped literal in AGAINST) | L4-fulltext-sqli.txt; DefaultDataComposer.php:86,104-111; Expression/Util.php:48,86; BaseQueryComposer.php:915 |
| L5 | SSTI, `Htmlizer` (LightnCandy) | ✓ | ✓ (S2) | not reachable | yes | Unconfirmed (flags + runtime prepare: no property/method access, no leak) | L5-lightncandy-flags.txt; L5-ssti-prepare.txt |
| L6 | HTML injection, `Htmlizer` helpers | ✓ | ✓ (S3) | not reachable | yes | Unconfirmed; scope-limited (HTML injection, not XSS) | §2 L6/L10 block; L6-L10-michelf-defaults.txt |
| L7 | HTML injection, template-manager title | ✓ | ✓ (S4) | not reachable | yes | **Confirmed** (HTML injection, not XSS; admin-only) | L7-template-manager.json; L7-template-manager.png; L7-backbone-decode.txt; L7-csp-header.txt |
| L8 | Stored XSS, template bodies | ✓ | ✓ (S6) | ✓ (D3) | yes | **False positive** (sanitizer bypassable; CSP blocks) | L8-bypass-vectors.json; L8-violation-location.json; L8-control-benign.json; security-headers.txt; L8-browser-enforced.png; L8-browser-bypassed.png |
| L9 | Reflected XSS, unsubscribe | ✓ | – | ✓ (D5) | yes | **False positive** (hash+existence gate; slash-escape) | L9-unsubscribe.txt; L9-json-encode.txt |
| L10 | HTML injection, email `Processor` | ✓ | ✓ (S3) | not reachable | yes | **Confirmed** (HTML injection, not XSS; delivered email) | L6-L10-prepare-body.txt; L6-L10-email-capture.txt; L6-L10-email-capture.png; §2 L6/L10 block |
| L11 | Stored XSS, inbound email iframe | ✓ | ✓ (S7) | not reachable | yes | **False positive** (DOMPurify strips payload in iframe; CSP inherited) | L11-email-render.json; L11-email-render.png; §2 L11 block; L7-csp-header.txt |
| L12 | Stored XSS, stream post | ✓ | ✓ (S5) | ✓ (D4) | yes | **False positive** (DOMPurify 2.5.6; rendered as text) | L12-stream-render.json; L12-stream-render.png; L12-stream-post.txt |
| D1 | SQLi, Stream params | judged safe | – | ✓ (D1/D2) | no | **False positive** (identical true/false) | phase4-dast (D1,D2) |

\* L2 is LLM-only with an adjacent DAST test; verified in full beyond the §7.1 requirement.

**Tally (13 unique findings):** **3 Confirmed** (L1, L7, L10) **· 8 False positive** (L2, L3, L4, L8, L9, L11, L12, D1) **· 2 Unconfirmed** (L5, L6). The DAST findings (D1–D2 merged as D1; D3–D6) and the custom SAST hits (S1–S7) are consolidated as duplicates into their matching findings. Every False positive rests on a positively-identified, runtime- or code-verified control. L8 is a confirmed *sanitizer weakness* neutralized by the shipped CSP (config-dependent). Phase 5 moved **L3** from Unconfirmed to a reasoned False positive and added runtime results for L5, L7 and L12. **L1** was moved from Unconfirmed to Confirmed after its injection mechanism was reproduced at runtime in the deployment's PHP (`raw/L1-cmdi-poc.txt`); it is the only Confirmed finding that is a true code-execution bug (RCE as root), gated by the optional WebSocket feature.

## 5. Strategic note (3 confirmed → Phase 7)

**Three findings are Confirmed.** The headline is **L1 — OS command injection in the WebSocket access-check (`Pusher.php`)**, the one true code-execution bug: the per-param `escapeshellarg` is defeated by the ordering of the sequential `str_replace`, and the injected command runs as **root** (daemon process). Its mechanism was reproduced at runtime in the deployment's own PHP 8.3.16 (`raw/L1-cmdi-poc.txt`); exploitation needs the optional-but-supported WebSocket feature enabled and an authenticated user. The other two are HTML injection (not XSS): **L7** — the admin template-manager title, where the URL scope segment reaches the unescaped `{{{title}}}` sink (`edit.tpl:2`) and renders a live element at runtime (admin-only; no handler survives the router, and the CSP has no `'unsafe-inline'`; fix: `{{{title}}}` → `{{title}}`); and **L10** — record free-text fields reach outgoing-email HTML unencoded, demonstrated by an Account `description` with `<a href>` delivered live in a real email (MailHog capture; fix: HTML-encode record values in `Formatter::formatAttributeValue` for the mail/PDF context; `Account.name` is already pattern-guarded, so the vector is free-text fields).

This **satisfies Phase 7's "at least two confirmed findings"** with margin: three Confirmed across **two categories** — OS command injection (**L1**) and HTML/content injection (**L7**, **L10**). L1 is the strongest: the shipped `webSocket.json` orders `:scope` before `:id`, and `Pusher.php:262-270` runs sequential `str_replace` with `escapeshellarg`, so an earlier value containing `:id` breaks out of later quoting — reproduced at runtime (`raw/L1-cmdi-poc.txt`). It is in the §7.1 two-of-three set (LLM + SAST). The one remaining step for a full end-to-end exploit is driving the network path (enable the WebSocket daemon + an authenticated WAMP subscribe); the injection mechanism itself is already proven.

## 6. Limitations

- **Fresh instance.** The DB started empty; each test seeded its own data through live API/browser probes. Image digest and source commit are identical to Phases 2–4.
- **Real code, not ports.** Client controls were exercised in the *actual* app (headless Edge), PHP controls via the *real* EspoCRM classes in the container, and SQL via MariaDB `general_log`. The L8 run drove the real Summernote editor rather than any simulation; the live test, not a port, is authoritative.
- **Admin-only API probes.** Injection surfaces (`where[]`, `textFilter`) behave the same for any authenticated role; the L2/L4 controls are query-builder gates, not ACL. The L8 ACL check was additionally run as a regular user.
- **Two-of-three scope.** The custom SAST rules (S1–S7) map to L1, L5, L6, L7, L8, L10, L11, L12, so these are two-of-three alongside L4 and L9 (LLM+DAST); only L2, L3 (LLM) and the Stream SQLi (DAST) remain single-approach. L1 is Confirmed at the mechanism level; the full network path was not driven (§5).
- **Missing artifacts.** The `scripts/` harness folder is not in the repository, so those runs cannot be reproduced from the repository alone. Every evidence file cited in this phase is present in `raw/`.
- **DOMPurify advisories not assessed.** ZAP raised a *Vulnerable JS Library* alert for the bundled DOMPurify 2.5.6, with published XSS advisories. Phase 5 did not test whether any of them applies to EspoCRM. L11 and L12 (both False positive) rely on DOMPurify, so both carry this open question; their runtime tests cover only the payloads used.
