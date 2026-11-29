# Source-code security review: EspoCRM 9.0.0 (commit edc39c2), injection and XSS only

None of these findings is confirmed. Every assessment below is based on the attached code. Where a path depends on omitted code, I name that code instead of assuming what it does.

## Summary table

| ID | Vulnerability type | File:lines | Source | Sink | Confidence | Initial assessment |
|---|---|---|---|---|---|---|
| F1 | OS command injection | Core/WebSocket/Pusher.php:217-237, 243-273, 95-124 | WAMP topic ID sent by an authenticated WebSocket client | `shell_exec($checkCommand)` (123) | code-supported candidate | Potentially valid |
| F2 | SQL injection | ORM/QueryComposer/BaseQueryComposer.php:1311-1320, 1356-1358, 2954-2963, 228-231 | Where-item `attribute` (complex expression) from `where`/`searchParams` | Raw SQL fragment returned by `getFunctionArgumentPart` | suspicious pattern | Requires further investigation |
| F3 | SQL / ORM-expression injection | BaseQueryComposer.php:2871-2894, 2795-2865, 2675-2683 | Where-item `value` | `convertComplexExpression($value)` after `{value}` string substitution | suspicious pattern | Requires further investigation |
| F4 | SQL injection (full-text expression serialisation) | Select/Text/FullTextSearch/DefaultDataComposer.php:86-111; BaseQueryComposer.php:905-916, 1269-1279 | `q` / `textFilter` query params; global search filter | `MATCH (...) AGAINST (...)` | suspicious pattern | Likely false positive (with one open dependency) |
| F5 | Server-side template injection | Tools/EmailTemplate/Processor.php:159-179; Core/Htmlizer/Htmlizer.php:100-125, 1006-1026 | Email-template subject/body written by a user | `LightnCandy::compile` + `LightnCandy::prepare` | suspicious pattern | Requires further investigation |
| F6 | DOM-based XSS / HTML injection | client/res/templates/admin/template-manager/edit.tpl:2; views/admin/template-manager/edit.js:72-89 | URL fragment `#Admin/templateManager/name=...` | `{{{title}}}` (unescaped) | suspicious pattern | Requires further investigation |
| F7 | Stored XSS (weak sanitiser) | client/src/view-helper.js:787-818; views/fields/wysiwyg.js:285-316 | Stored HTML field values (for example, inbound email body) | `{{{value}}}`, iframe `document.write`, `$summernote.html()` | suspicious pattern | Requires further investigation |
| F8 | Reflected XSS | Modules/Crm/EntryPoints/Unsubscribe.php:61-107; Core/Utils/Client/ActionRenderer.php:79-91; Core/Utils/ClientManager.php:264-276 | `emailAddress`, `hash`, `id` query params (no auth) | JSON inside an inline `<script>` in main.html:29 | unlikely | Likely false positive |
| F9 | Stored HTML injection in generated email | Tools/EmailTemplate/Processor.php:275-287 | Record field values (may come from external input) | HTML email body via `str_replace` | suspicious pattern | Requires further investigation |

---

## F1: OS command injection via double placeholder substitution in the WebSocket access check

**File and lines:** `application/Espo/Core/WebSocket/Pusher.php`, lines 95-124, 217-237, 243-273.

**Source of untrusted input:** The topic ID in a WAMP SUBSCRIBE message. Any user who holds a valid auth token can send one (`onOpen` 377-404). The code splits the topic on `.` and maps the segments to the category's `paramList`. These values are fully attacker-chosen, except that they cannot contain `.`.

**Data-flow path:**
1. `onSubscribe`: `$topicId = $topic->getId();` (97). The only check is `isTopicAllowed` (103), which verifies the category prefix (279-284).
2. `getAccessCheckCommandForTopic` (120) → `getParamsFromTopicId` (247): segment *i+1* becomes `$params[paramList[i]]` (226-234). Then `userId` is appended last (248).
3. A command template is built from `accessCheckCommand` (262).
4. Each placeholder is replaced in turn by `str_replace` (264-270). Every replacement scans the whole current string, including text inserted by earlier replacements.
5. `shell_exec($checkCommand)` (123).

**Relevant code:**
```php
        $command = $this->phpExecutablePath . " command.php " . $data['accessCheckCommand'];

        foreach ($params as $key => $value) {
            $command = str_replace(
                ':' . $key,
                escapeshellarg($value),
                $command
            );
        }
```
```php
            $checkResult = shell_exec($checkCommand);
```

**Existing security controls:** Each value is passed through `escapeshellarg` (267). User ID and auth token are reduced to `[a-zA-Z0-9-]` (387-388).

**Potential exploitation mechanism:** The substitution is not single-pass. Suppose an earlier parameter's value contains the literal text `:<laterKey>`. After the earlier value is quoted and inserted, a later iteration replaces that text as well. It inserts `escapeshellarg(laterValue)` inside the already single-quoted earlier value.

The opening quote added by the inner `escapeshellarg` therefore closes the outer quoted string, and the inner closing quote reopens it. As a result, the later value's content ends up outside quotes in the final shell string. If that later value contains shell metacharacters (`;`, `|`, `$(`, backticks, none of which need `.`), they would be interpreted by `/bin/sh` and the payload would run as the WebSocket daemon user.

The payload has to sit in a `paramList` parameter, not in `userId`, because the user ID is reduced to alphanumerics.

**Conditions required:**
- WebSocket is enabled and the daemon is running.
- The attacker is an authenticated user with a valid auth token.
- At least one category in `categoriesData` has an `accessCheckCommand` and **two or more** `paramList` entries.
- Ratchet passes the topic URI through without validation. Ratchet's CURIE prefix expansion may also affect `:` handling and needs checking.

**Suggested verification procedure (test environment only):**
1. Call `getAccessCheckCommandForTopic` through reflection, with a synthetic category such as `paramList: ['a','b']` and `accessCheckCommand: 'X --a=:a --b=:b'`. Use a topic whose first parameter contains `:b` and whose second contains a harmless marker such as `$(echo MARKER)`.
2. Print the resulting string and tokenise it with a harness that only echoes its arguments (for example `sh -c 'printf "[%s]\n" "$@"' _ ...`). Confirm whether the marker is evaluated rather than passed literally.
3. Inspect the real `categoriesData` source (WebSocket metadata) to see whether any shipped category meets the two-parameter condition.

**Suggested remediation:**
- Do not build shell strings at all. Run the check with `proc_open`, or Symfony `Process` with an argument array.
- If templating is kept, do one pass with `strtr($command, $map)`, which does not rescan replaced text.
- Validate each parameter against a strict allow-list (for example `^[A-Za-z0-9_-]+$`) before use.

**Missing information:**
- The definition of `categoriesData` (the WebSocket configuration/metadata) and the real `paramList`/`accessCheckCommand` values.
- How Ratchet normalises topic URIs.
- The daemon's runtime user.

**Initial assessment:** Potentially valid. The quoting break follows directly from the attached code, and only the configuration that would make it reachable is unverified.

---

## F2: SQL injection via the `#` alias branch of complex-expression arguments

**File and lines:** `BaseQueryComposer.php` 228-231, 1183-1246, 1260-1363 (especially 1311-1320 and 1356-1358), 2954-2963. Also `Select/Where/Checker.php` 110-132 and `Select/Where/ItemGeneralConverter.php` 172-174, 642-653.

**Source of untrusted input:** The `attribute` of a where item, taken from `where` / `whereGroup` / `searchParams` (SearchParamsFetcher 90, 105). Any API user who can list records controls it.

**Data-flow path:**
1. SearchParamsFetcher 105 or 90 → `SearchParams::fromRaw` (61).
2. SelectBuilder 489-491 → `applyWhereItem` with `forbidComplexExpressions` set by `$this->applyComplexExpressionsForbidden` (426-429).
3. Checker 116-120: complex expressions are rejected **only if** that flag is set. Each argument is then existence-checked at 123-131 via `getAllAttributesFromComplexExpression` (omitted).
4. ItemGeneralConverter 172-174 / 642-653 (`type: expression`) creates the key `attribute:`.
5. Composer 2554-2568 → `convertComplexExpression` (1183) → `getFunctionArgumentPart` (1224/1229).
6. For an argument starting with `#`, `sanitizeSelectAlias` is used instead of `sanitize` (1317-1319). The result is returned through `quoteColumn` (1356-1358), which is a no-op (228-231).

**Relevant code:**
```php
            $isAlias = str_starts_with($attribute, '#');

            /** @noinspection PhpDeprecationInspection */
            $attribute = $isAlias ?
                $this->sanitizeSelectAlias($attribute) :
                $this->sanitize($attribute);
```
```php
        $string = preg_replace('/[^A-Za-z\r\n0-9_:\'" .,\-()]+/', '', $string) ?? '';
```
```php
    protected function quoteColumn(string $column): string
    {
        return $column;
    }
```

**Existing security controls:**
- `sanitizeSelectAlias` strips characters outside letters, digits, `_ : ' " space . , - ( )`, CR and LF.
- The alias length is capped at 256 characters.
- Function names go through `sanitize` plus an allow-list (895-903).
- Checker checks that arguments exist and can block complex expressions entirely.

**Potential exploitation mechanism:** The allowed character set includes quotes, spaces, parentheses, commas, dots and `--`. Those are enough to express subqueries and boolean SQL. An argument prefixed with `#` inside an allowed function would be emitted into the WHERE clause almost verbatim, which could allow boolean- or error-based data extraction.

**Conditions required:**
- The list endpoint must **not** apply `withComplexExpressionsForbidden()` / `withStrictAccessControl()`. Global Search does apply it (GlobalSearch/Service 156); the record list path is not attached.
- `getAllAttributesFromComplexExpression` must not return `#`-prefixed arguments. If it does, Checker 159-160 throws BadRequest.
- `Util::parseArgumentListFromFunctionContent` must keep the argument intact.

**Suggested verification procedure:**
1. Read the record `find` service and `Where\Applier` to see which flags are passed.
2. Unit-test `getAllAttributesFromComplexExpression` and `parseArgumentListFromFunctionContent` with `#`-prefixed arguments.
3. On a test instance with query logging enabled, send a where item of type `expression` whose function argument is a `#`-prefixed benign marker, and inspect the generated SQL.

**Suggested remediation:**
- Treat aliases as identifiers. Restrict them to `[A-Za-z0-9_]` and quote them with `quoteIdentifier`.
- Never accept `#` aliases from user-supplied expressions; only allow aliases that were defined in the same query's `select`.
- Make `quoteColumn` quote identifiers.

**Missing information:**
- `QueryComposer\Util` (`isComplexExpression`, `parseArgumentListFromFunctionContent`).
- `getAllAttributesFromComplexExpression`.
- The record service / `Where\Applier`, and the Select applier for the `select` parameter (SearchParamsFetcher 167-171), which may reach `getSelectPart` (omitted).

**Initial assessment:** Requires further investigation. The sink is clearly unsafe, but whether user input can reach it depends on omitted gating code.

---

## F3: User value interpolated into an ORM expression via custom `where` definitions

**File and lines:** `BaseQueryComposer.php` 2582-2590, 2795-2865, 2871-2894, 2675-2683.

**Source of untrusted input:** The where-item `value`. Checker never inspects values, only attributes.

**Data-flow path:**
1. `getWherePartItem`: if the attribute's metadata defines a `where[operatorKey]` (2582-2589), control goes to `getWherePartItemCustom`.
2. `whereClause` branch → `applyValueToCustomWhereClause` (2812). For string right-hand sides, `{value}` is replaced by `(string) $value` (2880). For left keys ending in `:`, `{value}` is replaced via `stringifyArgument` (2886-2888).
3. `getWherePart(..., noCustomWhere: true)` (2860) → a left key ending in `:` sets `$isNotValue` (2554-2557).
4. `convertComplexExpression($entity, $value, ...)` (2680) parses the substituted string as an expression.

**Relevant code:**
```php
            } else if (is_string($right)) {
                if (!is_array($value)) {
                    $right = str_replace('{value}', (string) $value, $right);
                }
```
```php
            $expressionSql = $this->convertComplexExpression($entity, $value, false, $params);
```

**Existing security controls:** Inside the expression parser, identifiers are sanitized, function names are allow-listed and string literals are passed through `pdo->quote`. A `#`-prefixed fragment, however, would hit the F2 sink. The raw-`sql` branch uses `stringifyValue` (quoted) at 2864.

**Potential exploitation mechanism:** If any entity's metadata defines a custom where clause with a `key:` (expression) entry whose value contains `{value}`, the user's value is treated as expression syntax rather than data. An attacker could then inject functions or columns, and combined with F2, raw SQL. This would bypass `forbidComplexExpressions`, because Checker inspects only the attribute.

**Conditions required:** Such metadata exists, and the user can filter on that field.

**Suggested verification procedure:**
1. Search all `entityDefs` metadata for `where` definitions with `whereClause` keys ending in `:` and containing `{value}`.
2. Review `Expression\Util::stringifyArgument`.
3. Unit-test the composer with such a definition and a value containing `,`, `)`, `'` and `#`.

**Suggested remediation:** Substitute `{value}` only as a bound or quoted literal, for example via `Expression::value()`. Never build expression text from user data.

**Missing information:** The metadata definitions, and `Expression\Util::stringifyArgument` (lines 2895-2918 and the Util class are omitted).

**Initial assessment:** Requires further investigation. The mechanism is present, but whether any metadata makes it reachable is not visible in the attached code.

---

## F4: Full-text search filter serialised into a `MATCH ... AGAINST` expression

**File and lines:** `Select/Text/FullTextSearch/DefaultDataComposer.php` 86-111, 121-159; `Select/Text/Applier.php` 66-89; `BaseQueryComposer.php` 905-916, 1269-1279.

**Source of untrusted input:**
- The `q` and `textFilter` query parameters (SearchParamsFetcher 145-153), stored through `SelectBuilder::withSearchParams` (205-209).
- The global-search filter (GlobalSearch/Service 157, 173-176).

**Data-flow path:**
1. Text\Applier 76 → `compose` → `prepareFilter` (86).
2. `$argumentList = [...columns, $preparedFilter]` (104-107).
3. `ExpressionUtil::composeFunction` (111, omitted) serialises the arguments into an expression string.
4. The composer re-parses that string. String arguments are unescaped (`\'` → `'`) and passed to `pdo->quote` (1270-1278), then placed in `AGAINST ($queryPart ...)` (915).

**Relevant code:**
```php
        $expression = ExpressionUtil::composeFunction($function, ...$argumentList);
```
```php
            $string = $isSingleQuote ?
                str_replace("\\'", "'", $string) :
                str_replace('\\"', '"', $string);

            return $this->quote($string);
```

**Existing security controls:**
- `prepareFilter` removes `(` and `)` (124).
- The final value goes through `pdo->quote`.
- Non-string arguments go through `sanitize` and the allow-list.

**Potential exploitation mechanism:** This is only a risk if `composeFunction`'s escaping does not exactly mirror the parser's unescaping. Backslash handling is the likely mismatch, for example an input ending in `\`. A mismatch could let quotes and commas in the filter split it into extra arguments. Those would be sanitised identifiers (harmless), unless one begins with `#` (see F2). Boolean-mode operator abuse is a search-semantics issue, not SQL injection.

**Conditions required:** Full-text search is enabled for the entity (55-62), and the serialiser and parser are asymmetric.

**Suggested verification procedure:** Unit-test the round trip `composeFunction('MATCH_BOOLEAN', col, $f)` → `convertComplexExpression` with inputs containing `'`, `\`, `\'`, `\\'`, `,` and `#`. Assert that the result always contains exactly one quoted literal equal to `$f`.

**Suggested remediation:** Pass the search string as a value node (`Expression::value`) rather than through text serialisation.

**Missing information:** `Espo\ORM\Query\Part\Expression\Util::composeFunction`, `QueryComposer\Util::parseArgumentListFromFunctionContent` / `isArgumentString`, and the text `Filter` class.

**Initial assessment:** Likely false positive. The value is ultimately quoted by PDO, and the residual risk depends only on the serialiser round trip.

---

## F5: Server-side template injection in email templates (LightnCandy compile and eval)

**File and lines:** `Tools/EmailTemplate/Processor.php` 159-179; `Core/Htmlizer/Htmlizer.php` 100-125, 135-157, 918-1043.

**Source of untrusted input:** `EmailTemplate.subject` / `body`, written by any user with edit access to email templates. The exact role restrictions are ACL configuration and are not shown.

**Data-flow path:**
1. Processor 159-160 reads the template; 164-177 call `htmlizer->render($parent, $body, ...)` when a parent record exists and `{{ }}` is present.
2. Htmlizer 111 `prepare` → `handleAttributeHelper` rewrites `iterate` / `x-if` attribute values into `{{#each EXPR}}` / `{{#if EXPR}}` (1006-1026).
3. `LightnCandy::compile` (113-116) generates PHP source.
4. `LightnCandy::prepare($code)` (125) loads that source.

**Relevant code:**
```php
        $code = LightnCandy::compile($template, [
            'flags' => Flags::FLAG_HANDLEBARSJS | Flags::FLAG_ERROR_EXCEPTION,
            'helpers' => $helpers,
        ]);
```
```php
            return "{{#$helper $expression}}";
```
```php
        $data['__injectableFactory'] = $this->injectableFactory;
        $data['__config'] = $this->config;
```

**Existing security controls:**
- Fixed flags with no `FLAG_METHOD`/`FLAG_PROPERTY`.
- Helpers come from an allow-list plus metadata.
- `<tcpdf ` is removed (1036).
- Record values are passed as data, not compiled.

**Potential exploitation mechanism:**
- If LightnCandy mis-encodes a crafted literal or path expression into the generated PHP, the template author could achieve PHP code execution.
- Separately, the root context exposes internal service objects (149-157). Whether a template can traverse them depends on LightnCandy's object handling.
- The `imageTag` (631-637) and `checkboxTag` (775-798) helpers insert hash arguments into HTML without encoding. Those values come from the author, so this is HTML injection by the author only.

**Conditions required:** The attacker can create or edit an email template, and a user (or automation) processes it with a parent record.

**Suggested verification procedure:**
1. Identify the bundled LightnCandy version and check its advisories.
2. Fuzz `Htmlizer::render` in a test harness with templates containing quotes, backslashes and `'.` sequences in literals, block parameters and `iterate` attributes. Inspect the compiled PHP for broken string literals.
3. Test whether `{{__config.…}}` resolves anything.

**Suggested remediation:**
- Remove service objects from the template root; pass them to helpers through a closure instead.
- Restrict template editing to trusted roles.
- Keep LightnCandy updated, or render with a sandboxed engine.

**Missing information:**
- LightnCandy source/version.
- Who can edit EmailTemplate (ACL).
- The callers of `Processor::process`.
- The PDF rendering path, where `{{{ }}}` output containing `<tcpdf` tags from record data could matter if TCPDF calls are enabled.

**Initial assessment:** Requires further investigation. User-written templates are compiled to PHP, but no concrete break-out is visible in the attached code.

---

## F6: Unescaped title in the Template Manager edit view

**File and lines:** `client/res/templates/admin/template-manager/edit.tpl` 2; `views/admin/template-manager/edit.js` 72-89, 36-41; `views/admin/template-manager/index.js` 96-101, 124-127; `controllers/admin.js` 275-279; `router.js` 132-135, 453-477, 536-538; `language.js` 96-131.

**Source of untrusted input:** The URL fragment `#Admin/templateManager/name=<value>`. An attacker could send this link to an admin.

**Data-flow path:**
1. The router matches `:controller/:action/:options`.
2. `_parseOptionsParams` splits on `&` and `=` (465-473).
3. `actionTemplateManager` passes `{name}` on; `index.js` 96-101 → `edit.js` `fullName.split('_')` (77-82).
4. `this.title = this.translate(this.name, 'templates', 'Admin')` (86). On a miss, `Language.get('Global', ...)` returns the raw name (105-107), so the title is the attacker's string. The scope part behaves the same (88).
5. `edit.tpl:2` renders `{{{title}}}` without escaping.

**Relevant code:**
```html
    <h4>{{{title}}}</h4>
```
```js
        if (scope === 'Global') {
            return name;
        }
```

**Existing security controls:**
- Admin-only access (`checkAccessGlobal` 36-42).
- The value cannot contain `=`, `&` or `_`. Backbone's `decodeURI`-based decoding does not turn `%3D` into `=`.
- Rendering only happens after `getTemplate` succeeds (93-129).
- CSP `script-src 'self' 'nonce-…' 'unsafe-eval'` (ClientManager 106), which blocks inline handlers.

**Potential exploitation mechanism:** HTML injection into the admin page. Script execution looks unlikely, because without `=` the attacker cannot write HTML attributes, and CSP blocks inline handlers anyway.

**Conditions required:** The admin opens a crafted link, and the backend returns a template for an unrecognised name.

**Suggested verification procedure:** On a test instance, open a crafted fragment containing harmless markup such as `<b>`. Check whether it renders as bold text, and whether the Ajax call succeeds for unknown names.

**Suggested remediation:** Use `{{title}}`, and validate `name` against the metadata template list before use.

**Missing information:** The `TemplateManager` backend controller, `View.translate`, and Backbone's `decodeFragment` implementation.

**Initial assessment:** Requires further investigation. The unescaped sink is clear, but the input constraints and CSP probably limit it to HTML injection.

---

## F7: Regex-based "moderate" HTML sanitiser for WYSIWYG fields

**File and lines:** `client/src/view-helper.js` 787-818, 826-881; `views/fields/wysiwyg.js` 285-316, 415-417, 612-614; `res/templates/fields/wysiwyg/detail.tpl` 7.

**Source of untrusted input:** Stored HTML field values. For example, an inbound email body arrives from an unauthenticated external sender (DefaultImporter 158, parser omitted), and authenticated users can submit HTML fields.

**Data-flow path:**
1. `getValueForDisplay` / `getValueForEdit` / `getValueForIframe` → `sanitizeHtml`. When `htmlPurificationDisabled` is set (290-292), or `htmlPurificationForEditDisabled` (311-313), this calls `moderateSanitizeHtml` instead of DOMPurify.
2. The output reaches `{{{value}}}` (detail.tpl:7), the iframe `document.write` (417) or jQuery `.html()` (614).

**Relevant code:**
```js
        value = value.replace(/<\/?(script)[^><]*>/gi, '');
```
```js
        value = value.replace(/href=" *javascript:(.*?)"/gi, () => {
```

**Existing security controls:**
- The default path uses DOMPurify (294-299).
- The moderate path is a blacklist: it removes listed tags in a single pass, rewrites `on*=` attributes, and removes quoted `javascript:` in `href`/`src`.
- CSP blocks inline scripts and handlers.

**Potential exploitation mechanism:** The blacklist has known bypass shapes:
- A nested tag split by an inner tag is reassembled by the single-pass removal.
- Unquoted or entity-encoded `javascript:` URLs are not matched.
- Other URL-bearing attributes such as `formaction` and `xlink:href` are not handled.

With CSP active, the impact is limited. Without CSP (`clientCspDisabled`), this could become stored XSS.

**Conditions required:** A field view sets one of the purification-disabled flags, and the victim views or edits the record.

**Suggested verification procedure:**
1. Search the client code for `htmlPurificationDisabled = true` and `htmlPurificationForEditDisabled = true`.
2. Feed known blacklist-bypass test strings to `moderateSanitizeHtml` in a unit test and compare the output against DOMPurify's.

**Suggested remediation:** Replace `moderateSanitizeHtml` with DOMPurify, using a permissive configuration where needed.

**Missing information:** Which views set the flags; the server-side storage path; whether CSP is enabled in the deployment.

**Initial assessment:** Requires further investigation. The sanitiser is weak, but it is not the default, and the attached code does not show which views enable it.

---

## F8: Unsubscribe entry point, query data in an inline script

**File and lines:** `Modules/Crm/EntryPoints/Unsubscribe.php` 61-107; `Modules/Crm/Tools/MassEmail/UnsubscribeService.php` 273-278, 322-337, 290-317; `Core/Utils/Client/ActionRenderer.php` 79-91; `Core/Utils/ClientManager.php` 238, 264-276; `html/main.html` 29.

**Source of untrusted input:** The `emailAddress`, `hash` and `id` query parameters. This entry point needs no authentication.

**Data-flow path:**
1. `processWithHash` builds `actionData` (102-106).
2. `isSubscribedWithHash` runs first and throws NotFound unless `hasher->hash($emailAddress) === $hash` and the address exists (324-334). The `id` path similarly throws unless the queue item exists (293-314).
3. `Json::encode($data)` is placed in the run script (79-91), which `str_replace` inserts into the nonce'd inline `<script>` (main.html 29).

**Relevant code:**
```php
        $encodedData = Json::encode($data);
```
```php
        foreach ($data as $key => $value) {
            ...
            $html = str_replace('{{' . $key . '}}', $value, $html);
        }
```

**Existing security controls:**
- The keyed-hash gate, which an attacker cannot forge for an arbitrary email address.
- JSON encoding (whether `/` is escaped depends on `Json::encode`'s flags, which are not attached).

**Potential exploitation mechanism:** The only theoretical route is an existing email address that contains `</script>`, combined with a valid hash.

A secondary oddity: the placeholder loop rescans text it has already inserted. A `{{basePath}}` or `{{nonce}}` string inside the inserted JSON would be expanded. That is not script execution.

**Conditions required:** An attacker-controlled address stored in the database and a hash obtained from a real mailing.

**Suggested verification procedure:** Check `Json::encode`'s flags; test with an email address containing `</script>` in a test database.

**Suggested remediation:** Encode with `JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT`, and do placeholder replacement in a single pass with `strtr`.

**Missing information:** `Espo\Core\Utils\Json`, `Hasher`, and email-address validation rules.

**Initial assessment:** Likely false positive. Input reaches the script context only after a keyed-hash check the attacker cannot pass for arbitrary values.

---

## F9: Record values inserted into HTML email templates

**File and lines:** `Tools/EmailTemplate/Processor.php` 275-287, 222-231.

**Source of untrusted input:** Attribute values of the parent, related or person records. These may originate externally, for example from lead capture or imported email.

**Data-flow path:** `formatter->formatAttributeValue($entity, $attribute, !$isHtml)` (275) → `str_replace('{Type.attr}', $value, $text)` (287) → HTML body in the `Result` object (214-219).

**Relevant code:**
```php
            $value = $this->formatter->formatAttributeValue($entity, $attribute, !$isHtml);
```

**Existing security controls:** Unknown, because `Formatter` is omitted. In the app, the email body is shown through DOMPurify in an iframe (wysiwyg.js 600-602). External mail clients are outside the app.

**Potential exploitation mechanism:** If `Formatter` does not HTML-encode values for HTML templates, an attacker could inject markup into outgoing emails (phishing content), or into the app if a purification-disabled view displays the body (see F7).

**Conditions required:** An HTML template that references the field, and attacker-controlled field data.

**Suggested verification procedure:** Read `Formatter::formatAttributeValue`, then render a template against a record whose name contains HTML markup.

**Suggested remediation:** HTML-encode all substituted values for HTML templates.

**Missing information:** `Tools/EmailTemplate/Formatter.php` and the placeholder providers.

**Initial assessment:** Requires further investigation. Safety depends entirely on omitted encoding code.

---

## Code areas examined and judged safe

- **Order-by** (`Order/Applier.php` 67-79, 172-176; composer 2211-2223, 2259-2271): user `orderBy` values with `.` or `:` are rejected and must be existing attributes. Sort direction is allow-listed to ASC/DESC. The `LIST:` prefix cannot be reached because `:` is rejected.
- **Where values** (composer 2651-2699, `quote` 2277-2296): scalars and array elements are passed to `pdo->quote`, or to integer/float/boolean literals. Plain attributes go through `sanitize` (2944-2947) plus `hasAttribute` (2571-2573).
- **Pagination** (`SearchParamsFetcher` 122-128, 183-185): `intval` plus an integer check.
- **Stream controller** (`after`, `beforeNumber`, 167-202): used only as where-item values, which are bound.
- **Inbound email In-Reply-To lookup** (`DefaultImporter` 549-552): an ORM value, quoted. Dates are parsed with `DateTime`.
- **Fiscal `YEAR_`/`QUARTER_` functions** (composer 918-946): the shift is cast to `int` after `is_numeric`.
- **Pusher auth-token check** (387-388, 414): the token is reduced to `[a-zA-Z0-9-]`, so no shell metacharacters are possible. A leading `-` could theoretically be read as an option; worth a defensive `--`.
- **Htmlizer XPath** (944): the attribute name is a constant.
- **Stream post rendering** (`post.js` 47-109; `view-helper.js` 702-730): markdown passes through DOMPurify first. Afterwards, only DOM APIs, jQuery `.attr`, and a regex over already-sanitised attribute text are applied.
- **Default WYSIWYG path and email quote handling** (`wysiwyg.js` 285-301; `body.js` 189-229): DOMPurify runs before any `innerHTML` or `document.write`.
- **Handlebars helpers** `breaklines`, `options`, `dropdownItem`/`button` (when `html` is absent): output is escaped or built with jQuery `.text`/`.attr`. The `html`/`iconHtml` parameters are developer-supplied.
- **Global search `VALUE:` select** (`GlobalSearch/Service.php` 167): the entity type comes from config. Strict access control is applied (156).

**Code needed to close the open items:**
- `QueryComposer\Util` and `Expression\Util`
- `getAllAttributesFromComplexExpression`
- The record `find` service / `Where\Applier` / `Select\Applier`
- `Json::encode`
- Email template `Formatter`
- LightnCandy version
- WebSocket category metadata
- `TemplateManager` backend controller
- Views that set `htmlPurificationDisabled`
