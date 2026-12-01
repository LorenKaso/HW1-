# 7. Independent Verification {#s7}

<div class="box key"><p><span class="tag t-ver">VERIFIED</span> This section contains the only final classifications in the report. Each classification rests on a control or behaviour we identified ourselves, either in the deployed code at commit <code>edc39c2</code> or at runtime. We used the live API, a real browser (headless Edge with Playwright), the MariaDB query log, the PHP in the container, and a real delivered email. Following §7.1 of the assignment, we did <b>not</b> classify a finding as a false positive just because it could not be reproduced: every false positive below names the control that stops it. All Phase 5 material is in <code>phase5-verify/</code>. The evidence files are reproduced in Appendix E (logs) and Appendix G (screenshots), and the source excerpts are in Appendix F.</p></div>

## 7.1 What was verified, and how duplicates were consolidated {#s7-1}

**The two-of-three set** (§7.1 of the assignment). These findings were reported by at least two of the three approaches:

- **SAST and LLM:** L1 (S1), L5 (S2), L6 and L10 (S3), L7 (S4), L12 (S5), L8 (S6), L11 (S7).
- **LLM and DAST:** L4 (D6) and L9 (D5).

So the set is **{L1, L4, L5, L6, L7, L8, L9, L10, L11, L12}**, and every one of them received the full A–G analysis. We also verified **L2** in full, beyond what §7.1 requires, because it shares the SQL surface. L3 (reported by the LLM only) and D1 (DAST only) received a shorter block, as the template still requires a block for every unique finding.

**Duplicates.** Each D-finding is a DAST test of an LLM hypothesis, so it is merged into that finding as a **Duplicate**: D3 → L8, D4 → L12, D5 → L9, D6 → L4 (and the L2 surface next to it). D1 and D2 are one underlying issue (SQL injection in the stream-list parameters), counted once as **D1**. The SAST findings S1–S7 are Duplicates of the L-findings listed above. In total, every one of the 25 IDs from Phases 2–4 (L1–L12, S1–S7, D1–D6) appears exactly once in the 13 unique findings.

**Final tally: 3 Confirmed (L1, L7, L10) · 8 False positive (L2, L3, L4, L8, L9, L11, L12, D1) · 2 Unconfirmed (L5, L6) · 12 Duplicates merged (S1–S7, D2–D6).** The 13 unique findings plus the 12 duplicates account for all 25 IDs.

---

### Finding ID: L1 — OS command injection in the WebSocket access check {#v-l1}

- **Reported by:** LLM (A: F1, B: CMDI-1; both rated it *Potentially valid*) and SAST (S1, `php-dangerous-exec-nonliteral`). DAST could not reach it.
- **Vulnerability type:** OS command injection (CWE-78).
- **File and line:** `application/Espo/Core/WebSocket/Pusher.php`. **Sink 1:** `shell_exec($checkCommand)` at `:123`, with the command built by `getAccessCheckCommandForTopic()` at `:243-273` (the loop is at `:262-270`). **Sink 2:** `shell_exec(… " command.php AuthTokenCheck " . $authToken)` at `:414`. The command template is in `application/Espo/Resources/metadata/app/webSocket.json`.
- **Source:** *Sink 1:* the **topic ID** of a WAMP subscribe message. It is processed only after the connection is bound to an authenticated user (`getUserIdByConnection`, `:110`), so the attacker must be **any authenticated user**. *Sink 2:* the `authToken` from the WebSocket connection query, which is reachable **before** authentication.
- **Sink:** `shell_exec()`, which runs the string through `/bin/sh -c`.
- **Data-flow explanation:** `onSubscribe` → `isTopicAllowed()` checks only the first dot-separated segment (`:103`, `:279-284`) → `getParamsFromTopicId()` splits the topic on `.` and maps the parts to `paramList` = `["scope","id"]` (`:217-238`) → `userId` is appended (`:248`) → the command template `AclCheck --userId=:userId --scope=:scope --id=:id --action=read` is prefixed with `php command.php` (`:262`) → for each parameter **in the order scope, id, userId**, `str_replace(':'.$key, escapeshellarg($value), $command)` runs over the **whole** string (`:264-270`) → `shell_exec` (`:123`).
- **Existing security controls:** *Sink 2:* `preg_replace('/[^a-zA-Z0-9\-]+/', '', …)` (`:387`) leaves only letters, digits and `-`, so no shell metacharacter or space survives. **This control works.** *Sink 1:* `escapeshellarg()` on each value. It quotes each value correctly *by itself*, but the replacements run one after another over the whole string. An earlier value that contains the text `:id` is therefore edited again by the later `:id` replacement, **inside its own quotes**, and the quoting breaks. **This control is defeated by the order of operations.** The daemon runs only when `useWebSocket` is enabled; the default is false (`Resources/defaults/config.php:264`).
- **Verification procedure:** We read both sinks and traced each input. Then we copied the exact command-building code (`getCategoryData` `:197-212`, `getParamsFromTopicId` `:217-238`, and the loop `:262-270`) verbatim into a harness, together with the real `webSocket.json` template. We ran the harness in the deployment's own PHP (**PHP 8.3.16**, inside `espocrm/espocrm:9.0.0-apache`) and executed the built string through `shell_exec`, exactly as `:123` does. The `php command.php` prefix was replaced by the harmless shell built-in `true`, so nothing ran against a live instance. We also ran a benign control topic.
- **Evidence:** Appendix E.1 (`L1-cmdi-poc.txt`, verbatim output) and E.2 (`L1-cmdi-poc.php`, the harness); the excerpts are in Appendix F.1. With the topic `recordUpdate.:id.; id > /tmp/PWNED ; echo `:

```text
scope = ":id",  id = "; id > /tmp/PWNED ; echo "
after :scope →  … --scope=':id' --id=:id …
after :id    →  … --scope=''; id > /tmp/PWNED ; echo '' --id='; id > /tmp/PWNED ; echo ' --action=read
/tmp/PWNED exists?  : YES -> INJECTED COMMAND RAN
/tmp/PWNED contents : uid=0(root) gid=0(root) groups=0(root)
```

The benign topic `recordUpdate.Account.5a1b2c3d` built a correctly quoted, inert command. We also checked the process user: the image sets no `USER`, and `docker-websocket.sh:338` starts `websocket.php` without dropping privileges, so in the official image **the daemon runs as root**. The ZeroMQ extension is already in the image (`php -m` lists `zmq`), so enabling WebSocket is a single settings change.

@@git application/Espo/Core/WebSocket/Pusher.php | 120-123, 262-272

- **Final classification:** <span class="c-conf">Confirmed</span>: OS command injection, reachable only when WebSocket is enabled. The breakout was reproduced at runtime in the deployment's PHP, using the shipped metadata. Sink 2 (`:414`) is **not** vulnerable (allow-list). **Not done:** the full network path (enable WebSocket, start `websocket.php`, then send an authenticated WAMP subscribe) was not driven end to end. Only the injection mechanism, which is the vulnerable code itself, was executed.
- **Security impact:** **Critical.** Any authenticated user can run arbitrary OS commands **as root** on any instance where the optional, supported WebSocket feature is enabled. That means full compromise of the server, the database credentials and every stored record.
- **Remediation recommendation:** Do not call a shell. Build the command as an **argument array** and run it with Symfony `Process`, so no shell parsing happens. Substitute the placeholders in a single pass (`strtr`), and keep each value as one argument. Escaping alone is not a fix (§7.2 Example B of the assignment). Implemented and re-tested in §9.1.

---

### Finding ID: L2 — SQL injection through a `where[]` complex expression / `#` alias {#v-l2}

- **Reported by:** LLM (A: F2, B: SQLI-1; both *Requires further investigation*). DAST tested the neighbouring `q` surface (D6). Not two-of-three; verified in full anyway.
- **Vulnerability type:** SQL injection (identifier / expression position).
- **File and line:** `application/Espo/ORM/QueryComposer/BaseQueryComposer.php:1300-1331` (a complex-expression argument is written into WHERE; an argument starting with `#` passes only `sanitizeSelectAlias`, `:2954-2963`). The gate is `Core/Select/Where/Checker.php:110-118`.
- **Source:** `where[i][attribute]` on `GET /api/v1/{Entity}`, which any authenticated user controls.
- **Sink:** composition of the SQL WHERE clause. The attribute is an identifier position, so it cannot be parameterized.
- **Data-flow explanation:** list action → `SearchParams` → `SelectBuilder`. The list service builds with `withStrictAccessControl()` (`Core/Record/Service.php:836`), which sets `withComplexExpressionsForbidden()` (`SelectBuilder.php:217-224`). The flag reaches `Where\Checker::check()` → `QueryUtil::isComplexExpression($attribute)` (`ORM/QueryComposer/Util.php:34-57`). That function returns true for a quoted or numeric literal, for anything containing `.` or `:`, and for anything starting with `#` → `Forbidden`.
- **Existing security controls:** (1) The ban on complex expressions, applied before any SQL is built. (2) The attribute must exist on the entity (`Checker.php:159-160`). (3) We audited **all 28** `withSearchParams` / `withWhere` builder call sites. 22 apply the ban. 5 accept no user `where` (they build fixed server-side items only). 1 is the legacy `SelectManager.php:893`, which nothing in core calls. Every path that accepts a user `where[]` from outside applies the ban.
- **Verification procedure:** We read the sink and the gate, then did the call-site audit. We then sent complex-expression payloads to the live list API (`GET /api/v1/Account`).
- **Evidence:** Appendix E.3 (`L2-where-sqli.txt`, the full requests and responses) and E.4 (`L2-callsites-audit.txt`). Results: `attribute=name` → **200** (the baseline is accepted). `#name`, `MONTH:(createdAt)`, `assignedUser.id` and `#(SELECT 1)` → **403**, `X-Status-Reason: Complex expressions are forbidden in where.` `name)--` → **400**, "Not existing attribute".
- **Final classification:** <span class="c-fp">False positive</span>. The LLM's dangerous branch exists, but no request can reach it: the strict-access-control path rejects every complex expression at `Checker.php:117`.
- **Security impact:** None as shipped. If the branch were reachable, it would be SQL injection in WHERE (high).
- **Remediation recommendation:** No fix is needed. Keep the ban on every entry point that accepts a user `where`, and add a test that asserts it.

---

### Finding ID: L3 — SQL / ORM-expression injection through a custom-where `{value}` {#v-l3}

- **Reported by:** LLM only (A: F3 *Requires further investigation*; B: SQLI-3 *Likely false positive*). This is a single-approach finding, so it was verified by code reading only.
- **Vulnerability type:** SQL / ORM-expression injection.
- **File and line:** `BaseQueryComposer.php:2864-2894` (`applyValueToCustomWhereClause`, `{value}` substitution). The concrete instance is the `emailAddress` custom where, with the expression key `LIKE:(emailAddress.lower, LOWER:({value})):` (`Core/Utils/Database/Orm/FieldConverters/Email.php:171`).
- **Source:** `where[].value` for a field that has a custom where definition.
- **Sink:** `convertComplexExpression()` after the string substitution, followed by SQL composition.
- **Data-flow explanation:** user value → it replaces `{value}` inside the metadata definition → if the key is an expression, the result is re-parsed as expression syntax → its arguments are emitted into SQL.
- **Existing security controls:** In an expression key, the value goes through `Expression\Util::stringifyArgument`, which wraps it in `'…'` and escapes `'` (`Expression/Util.php:63-86`). The re-parser never lets an escaped `'` close the string (`QueryComposer/Util.php:146`). The string argument is then emitted through `PDO::quote()` (`BaseQueryComposer.php:1269-1278`). The whereClause value (`:2876`) and the `sql` definition (`:2864`) also go through `quote()` / `PDO::quote()` (`:2277-2294`). The connection charset is utf8mb4 (`ORM/PDO/MysqlPDOFactory.php:38-69`), which is not one of the multibyte charsets that can bypass `PDO::quote`.
- **Verification procedure:** We read every path from `{value}` to SQL and found none where the value is not quoted.
- **Evidence:** code only. The cited lines are at commit `edc39c2` (excerpt in Appendix F.3). It was not tested at runtime.
- **Final classification:** <span class="c-fp">False positive</span> (based on code reading).
- **Security impact:** None found. If an unquoted path existed, the impact would be SQL injection (high).
- **Remediation recommendation:** No fix is needed.

---

### Finding ID: L4 — SQL injection through the full-text `textFilter` / `q` {#v-l4}

- **Reported by:** LLM (A: F4 *Likely FP*; B: SQLI-2 *Requires further investigation*) and DAST (D6, manual test). Merged duplicate: D6.
- **Vulnerability type:** SQL injection (full-text `MATCH … AGAINST`).
- **File and line:** `Core/Select/Text/FullTextSearch/DefaultDataComposer.php:86-111` (it builds `MATCH_*` through `Expression\Util::composeFunction`); `BaseQueryComposer.php:905-916` emits `MATCH (…) AGAINST (…)` (`:915`); the final quoting is `quote()` → `PDO::quote()` (`:2294`).
- **Source:** `textFilter` / `q` on the list API and the global search, controlled by any authenticated user.
- **Sink:** the full-text SQL fragment.
- **Data-flow explanation:** search text → `prepareFilter()` → serialized as a single-quoted, escaped argument of an expression string → the expression is re-parsed → the filter becomes the last `MATCH` argument → it is unescaped and passed to `PDO::quote()`.
- **Existing security controls:** (1) `prepareFilter()` strips `(` `)` (`:124`) and `--` (`:140`). (2) `stringifyArgument` wraps the value in `'…'` and escapes `'` (`Expression/Util.php:48, :86`). (3) The re-parsed string is emitted through `PDO::quote()`. The odd-quote check (`SelectManager.php:2384-2389`) exists only in the legacy SelectManager, so it is context, not the control we rely on.
- **Verification procedure:** We enabled the MariaDB `general_log` and sent full-text payloads to `GET /api/v1/Email` (the core entity with full-text search). We captured the real SQL at the sink, timed each request, and included an odd-quote probe.
- **Evidence:** Appendix E.5 (`L4-fulltext-sqli.txt`: the requests, status codes, timings and `general_log` lines).

| `textFilter` | Status / time | SQL at the sink (`general_log`) |
|---|---|---|
| `zzz` | 200 / 1.04 s | below the full-text minimum length, so `MATCH` is not used |
| `zzz' OR '1'='1` | 200 / 0.59 s | `AGAINST ('zzz\' OR \'1\'=\'1' IN BOOLEAN MODE)` |
| `zzz' OR SLEEP(3)-- -` | 200 / **0.52 s** (no 3-second delay) | `AGAINST ('zzz\' OR SLEEP3 ' IN BOOLEAN MODE)` |
| `zzz' OR 1=1` (odd number of quotes) | 200 / 0.48 s | `AGAINST ('zzz\' OR 1=1' IN BOOLEAN MODE)` |

- **Final classification:** <span class="c-fp">False positive</span>. In every case the whole payload stays **inside one escaped string literal**: it is data, not SQL syntax. Probe 3 also shows the first layer of defence at work, since `( )` and `--` were stripped before escaping. This supersedes the weaker Phase 4 test (D6), where both sides of the comparison were empty. *Limitation:* the LIKE branch uses the same `quote()` but was not re-run.
- **Security impact:** None found.
- **Remediation recommendation:** No fix is needed.

---

### Finding ID: L5 — Server-side template injection through LightnCandy (Htmlizer) {#v-l5}

- **Reported by:** LLM (A: F5, B: SSTI-1; both *Requires further investigation*) and SAST (S2, `lightncandy-compile-nonliteral`). Merged duplicate: S2.
- **Vulnerability type:** Server-side template injection (SSTI).
- **File and line:** `application/Espo/Core/Htmlizer/Htmlizer.php`, `render()` `:100-159`: `LightnCandy::compile($template, ['flags' => FLAG_HANDLEBARSJS | FLAG_ERROR_EXCEPTION, …])` (`:113-115`) → `LightnCandy::prepare($code)` (`:125`, which loads and runs the generated PHP) → `$renderer($data)` (`:159`). The root context also receives `__config`, `__entityManager`, `__serviceFactory`, `__injectableFactory` and other service objects (`:149-155`).
- **Source:** the template text itself, meaning the body or subject of an `EmailTemplate` or a PDF `Template`. The attacker must be able to **write or edit a template**. A default regular user cannot create EmailTemplate records (403, Appendix E.16), so the attacker needs a role that grants template editing.
- **Sink:** LightnCandy compiles the template into PHP code, which is then executed.
- **Data-flow explanation:** template author → `POST/PUT /api/v1/EmailTemplate` or `/Template` (stored as written) → `EmailTemplate/:id/prepare` with a parent record, or PDF printing → `Htmlizer::render()` → `prepare()` (it rewrites only `<tcpdf `, `iterate=` and `x-if=`) → `compile()` → `prepare()` → `$renderer($data)`.
- **Existing security controls** (the flag values were read from the vendored `dev-espo` fork in the running container, Appendix E.6):
    1. **No property or method access on objects.** `FLAG_HANDLEBARSJS = 192945080` and `FLAG_PROPERTY | FLAG_METHOD = 98304`, so `192945080 & 98304 = 0` and neither flag is set. `Runtime.php:172-185` reads `$v->$name` or calls `$v->$name()` only when these flags are set. None of the service objects in the context implements `ArrayAccess`.
    2. **Output escaping is on.** `FLAG_HBESCAPE` is part of `FLAG_HANDLEBARS`, and `FLAG_NOESCAPE` is not set.
    3. **No partials.** `FLAG_RUNTIMEPARTIAL` is not set, and no partials are passed.
    4. **A fixed set of helpers.** The helpers are hard-coded (`:527-806`) plus classes registered in admin-controlled metadata (`:850-870`).
- **Verification procedure:** We read the sink and the flags, checked the flag bits against the vendored library, traced which callers pass user-written templates, and ran 7 probes through `POST /api/v1/EmailTemplate/:id/prepare` **with a parent record** (`parentType=Account`), so that `Htmlizer::render` was actually called.
- **Evidence:** Appendix E.6 (`L5-lightncandy-flags.txt`) and E.7 (`L5-ssti-prepare.txt`).
    - `{{name}}` → `Test Company 2`, and `{{__entityType}}` → `Account`: ordinary context values render.
    - `{{__config.passwordSalt}}`, `{{__config.get 'passwordSalt'}}` and `{{lookup __config 'passwordSalt'}}` → **empty**.
    - `{{__config}}` and `{{__entityManager}}` → HTTP 500 (a generic error page; nothing leaks).
    - We ran the captured output through a redactor that checks for the real `cryptKey`, `hashSecretKey` and database password inside the container: **0 hits**.
- **Final classification:** <span class="c-unc">Unconfirmed</span>. The sink is real and deserves suspicion: user-written text is compiled to PHP and executed with powerful objects in scope. However, the main control (no property or method access) was identified in the vendored code and confirmed at runtime. It is not a false positive, because we did not audit how the fork escapes template literals when it generates PHP code, which is a possible third escape route. It is not confirmed, because we demonstrated no breakout.
- **Security impact:** If exploited, it would mean PHP code execution in the web-server process. The attacker would need template-edit rights, which is an elevated, non-default role.
- **Remediation recommendation:** Restrict who can write templates. Remove the internal service objects from the render context, or wrap them in a read-only facade. Add a regression test that asserts the flag set (no `PROPERTY`, `METHOD`, `NOESCAPE` or `RUNTIMEPARTIAL`). Track the fork against upstream LightnCandy security fixes.

---

### Finding ID: L6 — HTML injection through the Htmlizer helpers (email / PDF) {#v-l6}

- **Reported by:** LLM (B: HTMLI-1; A mentions it as a side note in F5) and SAST (S3, matched by **vulnerability class**: S3's lines are in `EmailNotification/Processor.php`, not in the helper code). Merged duplicate: S3, shared with L10.
- **Vulnerability type:** HTML injection in rendered email or PDF output. This is not XSS: the output context is a mail client or a PDF.
- **File and line:** `Core/Htmlizer/Htmlizer.php`: `imageTag` (`:607-646`; `$id` at `:617`, `<img src="?entryPoint=attachment&id=$id"…>` at `:640`), `checkboxTag` (`:766-805`; `color` at `:775`, `:791`) and `file` (`:599`). All of them return `LightnCandy\SafeString`, so their output is **not escaped**.
- **Source:** the record-controlled image or file **ID** (`{field}Id`). The `width`, `height`, `color` and `option` arguments are written by the **template author**, who can already put any HTML into the template, so they give no extra privilege.
- **Sink:** the HTML of a generated email or PDF.
- **Data-flow explanation:** record `{field}Id` → the `imageTag` / `file` helper → `SafeString` → PDF (Dompdf) or email HTML.
- **Existing security controls:** The ID is checked against a pattern as a **mandatory** validation: `image.json` declares it in `mandatoryValidationList`, and `LinkType::checkPattern` (`Classes/FieldValidators/LinkType.php:55-71`) requires `^[A-Za-z0-9_=\-\.]+$` (`regExpPatterns.json:23-25`). Quotes, `<`, `>` and spaces are rejected, so the ID cannot leave the `src="…"` attribute. `barcodeImage` URL-encodes its value (`:714`), and plain `{{field}}` output is HTML-escaped.
- **Verification procedure:** We read each helper and every value that reaches it, identified who can write each value, and checked the validators. Not run.
- **Evidence:** code (Appendix F.6), plus `L6-L10-michelf-defaults.txt` (Appendix E.10) for the related notification path.
- **Final classification:** <span class="c-unc">Unconfirmed</span>. The pattern is unsafe (unescaped `SafeString` HTML), but the one value an attacker controls is pattern-validated, and we found no way to bypass that. One path remains unverified: records written by routes that skip field validation, such as import or formula.
- **Security impact:** If bypassed, HTML injection into PDFs or emails (content spoofing). It would not be script execution in the app.
- **Remediation recommendation:** Escape helper arguments (`htmlspecialchars`) before building the `SafeString`, and keep the mandatory ID pattern.

---

### Finding ID: L7 — HTML injection through the Template Manager title (`location.hash`) {#v-l7}

- **Reported by:** LLM (A: F6, B: XSS-2; both *Requires further investigation*) and SAST (S4, `handlebars-triple-stash-targeted`, `edit.tpl:2`). DAST did not reach it. Merged duplicate: S4.
- **Vulnerability type:** Reported as DOM-based XSS. **Verified as reflected HTML injection, not XSS.**
- **File and line:** sink `client/res/templates/admin/template-manager/edit.tpl:2`, `<h4>{{{title}}}</h4>` (raw triple-stash). The title is built in `client/src/views/admin/template-manager/edit.js:72-89`. `client/src/language.js:105-106, :120-131`: `translate()` falls back to returning the **key itself** when no translation exists.

@@git client/res/templates/admin/template-manager/edit.tpl | 1-3

@@git client/src/views/admin/template-manager/edit.js | 72-89

- **Source:** the URL fragment `#Admin/templateManager/name=<template>_<scope>`, delivered as a crafted link. The victim must be an **admin**: `Controllers/TemplateManager.php:58-60` returns Forbidden for anyone else, so the view never renders for them.
- **Sink:** `{{{title}}}`, inserted into the DOM as raw HTML.
- **Data-flow explanation:** `location.hash` → the router decodes route parameters with `decodeURIComponent` (Backbone, `client/lib/espo.js`; Appendix E.12) → `_parseOptionsParams` splits on `&` and `=` (`client/src/router.js:453-477`) → `options.name` → `split('_')` (`edit.js:77`) → `scope` → `translate(scope, 'scopeNames')` returns the raw key → `this.title` → `{{{title}}}`. The view renders only after `getTemplate` succeeds. The server does not validate `scope`, and it falls back to the default template (`TemplateFileManager.php:44-86`), so **a valid name with any scope** renders.
- **Existing security controls:**
    1. **Character restrictions.** `&`, `=`, `_` and `/` are delimiters, and percent-encoding does not help: Backbone decodes `%3D` *before* the split, so it is split just like `=`. As a result the reflected value cannot contain an attribute assignment (`=`), which rules out every event-handler vector. Tags without attributes (`<b>`, `<h1>`, `<marquee>`) still work.
    2. **The CSP.** `script-src 'self' 'nonce-…' 'unsafe-eval'`, with **no `'unsafe-inline'`** (Appendix E.13), blocks inline scripts.
    3. **Admin only.** Only an admin victim renders the view.
    There is **no escaping at the sink**.
- **Verification procedure:** We traced the construction of `title` and the render gate in the code, then opened three vectors as admin in headless Edge with the CSP as shipped, recording dialogs, CSP violations and the rendered DOM. This follows §7.2 Example D of the assignment.
- **Evidence:** Appendix E.11 (`L7-template-manager.json`), E.12 (`L7-backbone-decode.txt`), E.13 (`L7-csp-header.txt`), and Figure 7.1.
    - `notePost_<b>INJ77` → the header rendered `<h4>Note about Post · <b>INJ77</b></h4>`, a **live `<b>` element**.
    - `notePost_<img src=x onerror=alert(1)>` → the value was cut at `=` (`<img src`). **0 dialogs and 0 CSP violations**: nothing executed.
    - `…<b>INJ77</b>` (with a closing tag) → inconclusive, because `/` ends the route segment.

@@img phase5-verify/raw/L7-template-manager.png | **Figure 7.1** – L7 before the fix: the scope part of the URL fragment renders as a live `<b>` element in the admin Template Manager header ("Note about Post · **INJ77**"). | 80%

- **Final classification:** <span class="c-conf">Confirmed</span>: HTML injection, not XSS, admin-only. Attacker markup reaches an unescaped sink and renders as a live element. It is not XSS, because no `=` survives the router to form an event handler, and the CSP blocks inline script.
- **Security impact:** **Low.** Content spoofing in an admin's page, delivered by link. For example, fake instructions could be injected into a trusted admin page. It would become DOM XSS only if the router's character limits or the CSP were relaxed (for example with `clientCspDisabled = true`).
- **Remediation recommendation:** Escape the title (`<h4>{{title}}</h4>`). Also reject unknown `scope` values in `getTemplate`, and check `name` and `scope` against `metadata app.templates`. Implemented in §9.3.

---

### Finding ID: L8 — Stored XSS through the weak sanitizer on purification-disabled template bodies {#v-l8}

- **Reported by:** LLM (A: F7, B: XSS-1; Phase 2 assessment *Potentially valid*), SAST (S6) and DAST (D3, standard KB path). It was reported by all three approaches. Merged duplicates: S6, D3.
- **Vulnerability type:** Stored XSS (sanitizer bypass).
- **File and line:** `client/src/view-helper.js:787` `moderateSanitizeHtml()`, a regex blacklist. It is used instead of DOMPurify when a field sets `htmlPurificationForEditDisabled = true`. Three fields do: `client/src/views/email-template/fields/body.js:34`, `views/template/fields/body.js:33` and `views/admin/template-manager/fields/body.js:33`. It is called from `wysiwyg.js:285-316` and rendered at `:600-614`.
- **Source:** the stored WYSIWYG body of an EmailTemplate, PDF Template or Template Manager record. The server stores it exactly as submitted (Appendix E.15). The writer must have template-edit rights: a default regular user gets 403 (Appendix E.16).
- **Sink:** the Summernote editor DOM, or the same-origin iframe, of whoever opens the template for editing.
- **Data-flow explanation:** stored body → edit view → `getValueForEdit()` → `sanitizeHtmlLight()` → `moderateSanitizeHtml()` → inserted into the editor.
- **Existing security controls:** (1) The server stores the body as submitted, so there is no server-side control. (2) The regex sanitizer, which removes `on[a-z]+=` handlers and `<script>` in a single pass. (3) The **CSP** has no `'unsafe-inline'` (Appendix E.14). However, an admin can disable it entirely (`clientCspDisabled`, `ClientManager.php:102`).
- **Verification procedure:** We stored 10 bypass vectors, each in its own EmailTemplate. Each was opened in the edit view (the weak path) and the detail view, in a fresh headless Edge process (admin), in **two modes**: with the CSP as shipped, and as a control with the CSP bypassed **in the browser only** (Playwright `bypass_csp`). The control simulates `clientCspDisabled` without changing the app's configuration. We also ran a benign control.
- **Evidence:** Appendix E.17 (`L8-bypass-vectors.json`), E.18 (`L8-control-benign.json`), E.19 (`L8-violation-location.json`), and Figures 7.2 and 7.3.

| Vector | Shipped CSP | CSP bypassed | Left in the editor |
|---|---|---|---|
| v1 space before `=` | inconclusive (did not load; not counted) | – | – |
| v2 newline before `=` · v3 tab · v4 form feed | not executed | **executed** | live `onerror` |
| v5 `>` inside a quoted attribute | not executed | **executed** | live `onerror` |
| v6 `<details ontoggle>` · v7 `<svg><animate onbegin>` · v9 `/` separators · v10 mixed case | not executed | not executed | stripped |
| v8 nested `<scr<script>ipt>` | not executed | **executed** | live `<script>` |

**With the shipped CSP, 0 of the 9 vectors that loaded executed.** The browser blocked v2–v5 under `script-src-attr` and v8 under `script-src-elem`. **With the CSP bypassed, 5 vectors executed** (v2, v3, v4, v5, v8). These are real bypasses of `moderateSanitizeHtml`. The benign control produced 0 dialogs and 0 violations.

@@img phase5-verify/raw/L8-browser-bypassed.png | **Figure 7.2** – L8 control run with the CSP bypassed in the browser: vector v2 (newline before `=`) gets past `moderateSanitizeHtml` and its `onerror` fires. Headless Edge does not draw native dialogs, so the banner was added by the test harness to record the alert event. | 75%

@@img phase5-verify/raw/L8-browser-enforced.png | **Figure 7.3** – The same editor with the CSP as shipped: no dialog. The handler is blocked under `script-src-attr`. | 75%

- **Final classification:** <span class="c-fp">False positive</span> as shipped: 0 of 9 vectors executed under the shipped CSP. This is a **confirmed weakness of the sanitizer**, mitigated **only** by a CSP that an administrator can configure. The finding would be *Confirmed* on any deployment with `clientCspDisabled = true`. (D3, the Phase 4 test of the standard KB field, used DOMPurify and is a separate, safe path.)
- **Security impact:** None with the shipped configuration. With the CSP disabled, stored XSS in the session of any user who edits the template (high).
- **Remediation recommendation:** Replace the `moderateSanitizeHtml` blacklist with DOMPurify (allow-list) on these fields. Do not rely on the CSP as the only barrier. This is listed as hardening in §9.4.

---

### Finding ID: L9 — Reflected XSS through the unsubscribe entry point {#v-l9}

- **Reported by:** LLM (A: F8, B: XSS-5; both rated it *Likely false positive*) and DAST (D5). Merged duplicate: D5.
- **Vulnerability type:** Reflected XSS (into a JavaScript context).
- **File and line:** `Modules/Crm/EntryPoints/Unsubscribe.php:61-107` (NoAuth) → `Core/Utils/Client/ActionRenderer.php:79-91`, where `options: Json::encode($data)` is placed in an inline `<script>` → `html/main.html:29`.
- **Source:** the `id`, `emailAddress` and `hash` query parameters. No login is needed.
- **Sink:** an inline `<script nonce="…">` block in the page.
- **Data-flow explanation:** query parameters → `getEmailAddressWithHash()` (`UnsubscribeService.php:322-337`) → `ActionRenderer::render()` → `Json::encode()` → the inline script.
- **Existing security controls** (three independent controls, all checked live):
    1. **An unforgeable hash.** `Hasher::hash` = `md5(hash_hmac('sha256', $address, hashSecretKey, true))` (`Hasher.php:43-47`); a mismatch → `NotFound`.
    2. **The address must exist.** Even with a valid hash, an address that is not stored returns `NotFound`.
    3. **Encoding.** `Json::encode` uses `json_encode` (`Json.php:44-47`), which escapes `/`, so `</script>` becomes `<\/script>`.
- **Verification procedure:** We tested the invalid-hash path. We then generated a *valid* hash inside the container with the same expression as `Hasher::hash` (the secret was never printed), and requested the page before and after creating a Contact with that address. Finally we checked the `json_encode` escaping in the container's PHP.
- **Evidence:** Appendix E.20 (`L9-unsubscribe.txt`) and E.21 (`L9-json-encode.txt`).
    - (1) `hash=deadbeef` with `emailAddress="><script>alert(1)</script>@x.test` → **404**; the payload is not in the body.
    - (2a) A valid hash for an address that is not stored → **404**.
    - (2b) After `POST /api/v1/Contact` with that address → **200**, and the address is reflected inside `<script nonce>` as JSON.
    - (3) `json_encode('</script>')` → `"<\/script>"`.
- **Final classification:** <span class="c-fp">False positive</span>. A payload can neither reach the reflection (blocked by the hash and existence checks) nor break out of it (the JSON escapes `/`).
- **Security impact:** None found.
- **Remediation recommendation:** No fix is needed.

---

### Finding ID: L10 — HTML injection: record free-text fields into outgoing email HTML {#v-l10}

- **Reported by:** LLM (A: F9, B: HTMLI-2; both *Requires further investigation*) and SAST (S3 by class, plus a line-level hit at `Formatter.php:127` that Phase 3 had dismissed). Merged duplicate: S3, shared with L6.
- **Vulnerability type:** HTML / content injection in outgoing email. Not XSS: the output context is the recipient's mail client.
- **File and line:** `application/Espo/Tools/EmailTemplate/Formatter.php`: a text field goes only through `nl2br($value)` (`:127`); a generic string is returned as-is (`:176`); a WYSIWYG field is returned raw (`:120`). `Tools/EmailTemplate/Processor.php:275-287`: `str_replace('{Type.field}', $value, $text)` puts the value into the HTML body.

@@git application/Espo/Tools/EmailTemplate/Formatter.php | 114-128, 172-176

@@git application/Espo/Tools/EmailTemplate/Processor.php | 275-287

- **Source:** the field values of the record a template is applied to, for example `Account.description`. Anyone whose role grants **edit** on that entity can write them. This is ordinary CRM data entry, not an elevated right.
- **Sink:** the HTML body of an email that the CRM sends from the organisation's own address (compose, mass email).
- **Data-flow explanation:** record field → `Formatter::formatAttributeValue()` (no encoding) → `str_replace` into the template body (`Processor.php:287`) → result body → email → SMTP → the recipient's mail client.
- **Existing security controls:** **None for free-text fields.** `nl2br` is not an encoder. *Identifier and name fields* such as `Account.name` are pattern-validated: they reject HTML with `400 validationFailure/pattern`. The application's CSP does not apply in a mail client.
- **Verification procedure:** (1) We tried to store HTML in `Account.name`, which was rejected. (2) We stored the payload in `Account.description`, which was stored raw. (3) We called `POST /api/v1/EmailTemplate/:id/prepare` with a `{Account.description}` body. (4) We actually **sent** the email through EspoCRM's SMTP to the lab's MailHog sink and inspected the delivered MIME parts.
- **Evidence:** Appendix E.8 (`L6-L10-prepare-body.txt`), E.9 (`L6-L10-email-capture.txt`), and Figure 7.4. The delivered `text/html` part contained the markup **live and unchanged**:

```html
<p>About: <a href="//attacker.test">INJ6L10</a> <script>alert(1)</script> <img src=x onerror=alert(2)> — end.</p>
```

@@img phase5-verify/raw/L6-L10-email-capture.png | **Figure 7.4** – L10 before the fix: the email delivered to MailHog renders the injected link live; the `<img>` appears as a broken image. | 75%

- **Final classification:** <span class="c-conf">Confirmed</span>: HTML injection in outgoing email, not XSS. Attacker HTML from a free-text field was delivered live in a real email. Mail clients strip `<script>` and event handlers, so the impact is content injection, not script execution. The same class of bug, established by code reading only, also exists in the stream-notification emails (`EmailNotification/Processor.php:326, :492, :797` → `{{{post}}}`, with Michelf Markdown `no_markup = false`, Appendix E.10).
- **Security impact:** **Medium.** A low-privileged user can make the CRM send phishing links, fake "reset your password" blocks or tracking pixels to customers or colleagues, from the organisation's trusted address. Remote images can also reveal a recipient's IP address and when they opened the email.
- **Remediation recommendation:** HTML-encode record values for the HTML-email context in `Formatter::formatAttributeValue()` (`htmlspecialchars`, not for plain text). Run WYSIWYG values through a server-side HTML sanitizer. Render notification posts with `no_markup = true`, or sanitize them. Implemented for the confirmed free-text vector in §9.2.

---

### Finding ID: L11 — Stored XSS through an inbound email rendered in the email-body iframe {#v-l11}

- **Reported by:** LLM (B: XSS-3, *Likely FP*; A listed the path as safe) and SAST (S7, `js-dom-xss-sink`, WARNING). Merged duplicate: S7.
- **Vulnerability type:** Stored XSS (sent by an unauthenticated external sender).
- **File and line:** `client/src/views/fields/wysiwyg.js`: `renderDetail()` builds `<body>${bodyHtml}</body>` and calls `documentElement.write(...)` (`:376-417`); `getValueForIframe()` → `sanitizeHtml()` → DOMPurify (`:290-294`, `:600-602`; `view-helper.js:777-778`). `client/src/views/email/fields/body.js:156-228` `processQuotePart()` re-parses the sanitized HTML through `innerHTML` (`:191`, the S7 hit). The iframe has **no `sandbox` attribute** (`templates/fields/wysiwyg/detail.tpl:4`).
- **Source:** the HTML body of an inbound email from an external sender, which needs no CRM account. Users who can create Email records through the API control the same field.
- **Sink:** `document.write` into a **same-origin, unsandboxed** iframe.
- **Data-flow explanation:** inbound email → `Email.body` (stored raw) → email detail view → `views/email/fields/body` (`useIframe: true`) → `getValueForIframe()` → **DOMPurify** → `processQuotePart()` → `document.write`.
- **Existing security controls:** (1) **DOMPurify runs on every iframe path.** The only bypass flag, `htmlPurificationDisabled`, is never set to `true` anywhere in `client/src` or in the metadata. (2) The `innerHTML` in `processQuotePart` writes to a **detached** `div`, which does not execute scripts. (3) The **CSP is inherited** by the `about:blank` iframe and has no `'unsafe-inline'`. *Missing:* a `sandbox` attribute on the iframe.
- **Verification procedure:** We used the equivalent API probe in place of a mail server (§2.3). `POST /api/v1/Email` (Archived, `isHtml`) with a body containing `<img src=x onerror>`, `<script>`, and the mXSS vector `<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(2)>`. The stored body was byte-identical to what we sent. We then opened `#Email/view/<id>` in headless Edge as admin with the CSP as shipped, and measured the iframe DOM, dialogs and CSP violations.
- **Evidence:** Appendix E.22 (`L11-email-render.json`) and Figure G.1. The iframe rendered `<p>L11 start</p><img src="x"><math><mtext><table></table></mtext></math>`. Measured: **0 dialogs, 0 `img[onerror]`, 0 `<script>`, 0 elements with an `on*` attribute, and 0 CSP violations in the iframe.**
- **Final classification:** <span class="c-fp">False positive</span>. DOMPurify removed every payload, including the mXSS vector, before `document.write`, and the inherited CSP is a second barrier. *Open question:* ZAP flagged DOMPurify 2.5.6 as a *Vulnerable JS Library*, and we did not test whether any of its published advisories applies here (§8.2, Q10).
- **Security impact:** None found. If a sanitizer bypass existed, it would be **critical**: stored XSS triggered by an unauthenticated sender, running in a same-origin iframe without a sandbox.
- **Remediation recommendation (defence in depth):** Add `sandbox="allow-same-origin allow-popups"` (without `allow-scripts`) to the email iframe. Sanitize again after `processQuotePart`. Upgrade DOMPurify. Add a test asserting that `htmlPurificationDisabled` stays false for the email body.

---

### Finding ID: L12 — Stored XSS through a stream post {#v-l12}

- **Reported by:** LLM (B: XSS-4, *Likely FP*; A listed the path as safe), SAST (S5) and DAST (D4). It was reported by all three approaches. Merged duplicates: S5, D4.
- **Vulnerability type:** Stored XSS.
- **File and line:** `client/src/views/stream/fields/post.js:47-110` → `client/src/view-helper.js:702-730` `transformMarkdownText()` → `client/res/templates/fields/text/detail.tpl:6` `{{{htmlValue}}}`.
- **Source:** `Note.post` (`POST /api/v1/Note`), written by any user who can post to a stream and shown to every follower of the record.
- **Sink:** `{{{htmlValue}}}`, a raw `SafeString`.
- **Data-flow explanation:** stored post (raw) → `<` is escaped first (`:706`) → `marked.parse` → `DOMPurify.sanitize` (`:718`) → link rewriting (`:720-727`) → a `DOMParser` re-parse to add mention avatars (`post.js:77-105`) → `{{{htmlValue}}}`.

@@git client/src/view-helper.js | 702-730

- **Existing security controls:** the `<` pre-escape before Markdown parsing (`:706`), and DOMPurify 2.5.6 (`:718`), a well-audited allow-list sanitizer. What remains is only a theoretical mutation-XSS through the re-parse after sanitization.
- **Verification procedure:** We stored a post through the API with `XSS test <img src=x onerror=alert('L12')> <script>alert(1)</script>`. The read-back was byte-identical, so the server does not filter it. We then opened the Account in headless Edge (admin, CSP as shipped) and inspected the rendered post node.
- **Evidence:** Appendix E.23 (`L12-stream-post.txt`), E.24 (`L12-stream-render.json`), and Figure G.2. The post rendered as **encoded text**: `<p>XSS test &lt;img src=x onerror=alert('L12')&gt; &lt;script&gt;alert(1)&lt;/script&gt;</p>`. Measured: 0 dialogs, 0 `img` or `script` elements in the post, 0 `img[onerror]` on the page, 0 CSP violations. This matches the Phase 4 result (D4).
- **Final classification:** <span class="c-fp">False positive</span>. The `<` pre-escape and DOMPurify neutralise the payload. We found no concrete mutation vector.
- **Security impact:** None found.
- **Remediation recommendation:** No fix is needed. Optionally, sanitize again after the mention re-parse.

---

### Finding ID: D1 — SQL injection in the stream-list parameters (ZAP) {#v-d1}

- **Reported by:** DAST only (ZAP active scan; merges D1 and D2). The LLM judged these parameters safe. Merged duplicate: D2.
- **Vulnerability type:** SQL injection (boolean-based, as reported by ZAP).
- **File and line:** stream list → `Controllers/Stream.php:167-201` → the standard select builder (`Order\Applier.php:57-90` for `orderBy`; where items for `after`).
- **Source:** the `after`, `maxSize` (two instances) and `offset` parameters on `/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream`.
- **Sink:** the ORM query.
- **Data-flow explanation:** `after` → a where item `AFTER` on `createdAt` (`Stream.php:167`), whose value goes through the same quoting path as F1. `maxSize` / `offset` → the paging of the list query. `orderBy` → `Order\Applier`, which accepts only existing attributes.
- **Existing security controls:** value quoting through `PDO::quote()` for where values, and the `orderBy` allow-list (`hasAttribute()` → `BadRequest("Order by non-existing field")`, `Order/Applier.php:173-175`).
- **Verification procedure:** We repeated ZAP's boolean test (true and false conditions) by hand, and sent a stacked-query `orderBy`.
- **Evidence:** §6.4 and Figures 6.4 and 6.5. True and false gave identical responses (HTTP 200, 87 bytes); only the server-clock field `reactionsCheckDate` differed, and that is what ZAP measured. `orderBy=number;SELECT 1--` → **400**, "Order by non-existing field". *Limitation:* `maxSize`, `offset` and the user-stream URL were not re-tested one by one.
- **Final classification:** <span class="c-fp">False positive</span>.
- **Security impact:** None.
- **Remediation recommendation:** No fix is needed.

## 7.2 Consolidated verification table {#s7-2}

One row per unique finding (`phase5-verify/findings.csv`), with the source IDs merged into it and the evidence files.

@@csv phase5-verify/findings.csv | sort | finding_id:ID | merged_source_ids:Merged source IDs (duplicates) | vulnerability_type:Vulnerability type | reported_by:Reported by | two_of_three:Two of three? | final_classification:Final classification | evidence:Evidence

## 7.3 Limitations of the verification {#s7-3}

- **L1 was proven at the level of the mechanism.** The exact vulnerable code ran in the deployment's PHP, but the network path (WebSocket enabled, daemon started, authenticated subscribe) was not driven end to end.
- **The tests ran mainly as admin.** The injection controls we tested (the `where[]` ban and the full-text quoting) are query-builder gates, not ACL checks, so they apply to every authenticated role. We ran the L8 ACL check separately as a regular user.
- **We did not assess the DOMPurify 2.5.6 advisories** (ZAP's *Vulnerable JS Library* alert). L11 and L12 rely on DOMPurify, and their runtime tests cover only the payloads we used.
- **Some results rest on code reading only:** L3, L6 and the L10 notification-email path. The LIKE branch of L4 was not re-run.
- **Not every run can be repeated from the repository.** Apart from the two L1 harnesses, the Phase 5 scripts ran from a scratch workspace and were not kept. Every captured result is in `phase5-verify/raw/` (Appendix E).
