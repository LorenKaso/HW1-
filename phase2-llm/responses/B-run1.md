# EspoCRM 9.0.0 (edc39c2): Injection and XSS Source Review

The review is limited to the attached code. No finding here is confirmed; each one needs the verification listed with it. Line numbers refer only to the attached excerpts.

## Summary table

| ID | Vulnerability type | File:lines | Source | Sink | Confidence | Initial assessment |
|---|---|---|---|---|---|---|
| CMDI-1 | OS command injection (quoting broken by sequential placeholder replacement) | Pusher.php:217-238, 243-273, 123 | WebSocket topic ID (authenticated client) | `shell_exec` (:123) | code-supported candidate | Potentially valid |
| SQLI-1 | SQL injection via unquoted "alias" identifier in a complex expression | BaseQueryComposer.php:1302-1331, 1356-1357, 228-231, 2954-2963; Checker.php:116-120, 146-149 | `where[].attribute` | WHERE clause text | suspicious pattern | Requires further investigation |
| SQLI-2 | SQL injection via the round trip of the full-text filter through the expression parser | DefaultDataComposer.php:104-111, 121-159; BaseQueryComposer.php:905-915, 1260-1279 | `textFilter`, `q` | `MATCH … AGAINST` | suspicious pattern | Requires further investigation |
| SQLI-3 | SQL injection via a `{value}` substituted into an expression-typed custom where | BaseQueryComposer.php:2871-2893, 2675-2682 | `where[].value` (custom-where fields) | WHERE (expression) | suspicious pattern | Likely false positive |
| SSTI-1 | Server-side template injection (LightnCandy compile and eval of user-authored templates) | Processor.php:164-178; Htmlizer.php:109-159 | `EmailTemplate.body` / `subject` | `LightnCandy::compile` / `prepare` | suspicious pattern | Requires further investigation |
| HTMLI-1 | HTML injection in rendered templates (helper attributes not escaped) | Htmlizer.php:607-646, 766-805 | Template hash arguments / entity data | `LightnCandy\SafeString` output | suspicious pattern | Requires further investigation |
| HTMLI-2 | HTML and placeholder injection in email template processing | Processor.php:181-208, 275-287, 222-231 | Entity field values (possibly external, e.g. leads) | Email subject and body | suspicious pattern | Requires further investigation |
| XSS-1 | Stored XSS via the regex sanitizer `moderateSanitizeHtml` (defects shown in code) | view-helper.js:787-881; wysiwyg.js:285-306, 308-316, 612-614 | WYSIWYG field HTML (e.g. KB body) | `{{{value}}}`, iframe `document.write`, `$summernote.html()` | code-supported candidate (sanitizer defect); reachability unknown | Requires further investigation |
| XSS-2 | DOM-based HTML injection via route options | router.js:453-477, 536-537; admin.js:275-278; index.js:96-102; edit.js:72-90; edit.tpl:2; language.js:96-131 | `location.hash` `name=` | `{{{title}}}` | code-supported candidate (HTML injection); script execution unlikely | Requires further investigation |
| XSS-3 | Stored XSS in inbound email rendering (non-sandboxed same-origin iframe, HTML re-serialized after sanitizing) | wysiwyg.js:363-418, 600-602; body.js:156-229 | External email HTML body | iframe `document.write` | suspicious pattern | Likely false positive |
| XSS-4 | Stored XSS in Note.post (DOM re-parse after DOMPurify) | post.js:47-110; view-helper.js:702-730; text/detail.tpl:6 | `Note.post`, `Note.data.mentions` | `{{{htmlValue}}}` | unlikely | Likely false positive |
| XSS-5 | Reflected XSS into an inline script on the unsubscribe page | Unsubscribe.php:59-107; ActionRenderer.php:79-98; ClientManager.php:264-276; main.html:29 | `id`, `emailAddress`, `hash` | `{{runScript}}` | unlikely | Likely false positive |

---

## CMDI-1: OS command injection in the WebSocket access-check command

**File and lines:** `application/Espo/Core/WebSocket/Pusher.php`: 217-238, 243-273, 120-123, 279-284

**Source of untrusted input:** The WAMP topic ID in a subscribe message. Any client holding a valid auth token controls it fully. The `isTopicAllowed()` check (:279-284) constrains only the first dot-separated segment.

**Data-flow path from source to sink**
1. `onSubscribe` gets `$topicId = $topic->getId()` (:97) and checks only the category (:103).
2. `getAccessCheckCommandForTopic` (:243) calls `getParamsFromTopicId` (:217). There, each segment after the first becomes `$params[$paramList[i]]` with no character filtering (:219, :229-230). Segments can therefore hold any character except `.`.
3. `$params['userId']` is appended last (:248). Its value is server-side and was sanitized at :388.
4. Each `:key` placeholder is replaced in turn with `escapeshellarg($value)` (:264-270).
5. `shell_exec($checkCommand)` runs the result (:123).

**Relevant code snippets**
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

**Existing security controls**
- Each value goes through `escapeshellarg()`.
- The topic category is allow-listed.
- An authenticated connection is required (:381-404).
- `authToken` and `userId` are reduced to `[a-zA-Z0-9-]` (:387-388).

**Potential exploitation mechanism**

The replacement loop runs over the whole command string, including values that earlier iterations already inserted and quoted. Suppose an earlier parameter's value contains the literal placeholder of a later parameter, such as `:<laterKey>`. The later iteration then writes a second `escapeshellarg()` result inside the first one's single quotes. The two quote pairs cancel each other out, so the later value ends up unquoted in the shell. If that later value is attacker-controlled and contains shell metacharacters but no single quote, the shell interprets those metacharacters.

A second, separate weakness: `str_replace(':scope', …)` also matches the prefix of a longer placeholder such as `:scopeId`.

At :414, a token that starts with `-` passes the filter and lands in `command.php`'s argument list. That is option injection into Espo's own CLI parser, not into the shell. Its impact depends on `command.php`, which is not attached.

**Conditions required for exploitation**
- The WebSocket daemon is enabled (it is off by default).
- The attacker has a valid user session or token.
- At least one configured category has an `accessCheckCommand` that uses two or more topic-derived parameters, and an earlier parameter is replaced before a later attacker-controlled one. Whether such a category exists depends on `categoriesData`, which comes from metadata and is not attached.

**Suggested verification procedure**
1. Read `app.webSocket.categories` (or equivalent) metadata to confirm `paramList` and `accessCheckCommand` values.
2. Unit-test `getAccessCheckCommandForTopic()` through reflection, without executing anything. Use a topic whose earlier segment contains `:<nextParam>` and whose later segment contains shell metacharacters. Inspect the returned string with a shell tokenizer, such as Python `shlex`, to see whether the later value is still a single quoted word.
3. If it is not, confirm in an isolated lab instance, using a benign observable side effect.

**Suggested remediation**
- Do not build a shell string. Call the PHP CLI with an argument array, for example Symfony `Process` with an array command, or `proc_open` with an array.
- Alternatively, resolve the template in a single pass, for example `preg_replace_callback('/:([a-zA-Z]+)\b/', …)`, so inserted values are never rescanned.
- Also validate topic segments against a strict pattern such as `^[A-Za-z0-9_-]+$` before use.
- Reject tokens that start with `-`.

**Missing information:** The category metadata (`paramList`, `accessCheckCommand`), how the daemon is started (where `categoriesData` comes from), and the `command.php` argument parsing.

**Initial assessment:** Potentially valid. The quoting defect is fully visible in code, and exploitation depends only on daemon configuration and category metadata that were not attached.

---

## SQLI-1: Unquoted "alias" identifier emitted from complex-expression arguments

**File and lines**
- `BaseQueryComposer.php`: 1295-1331, 1352-1357, 228-231, 2954-2963, 2554-2568
- `Checker.php`: 110-131, 144-149
- `ItemGeneralConverter.php`: 176-178, 681-686

**Source of untrusted input:** `where[i][attribute]` in `GET /api/v1/{Entity}` (SearchParamsFetcher.php:105). Any authenticated user controls it.

**Data-flow path from source to sink**
1. SearchParamsFetcher.php:105 builds `$params['where']`. `SearchParams::fromRaw` is not attached.
2. `Checker::checkItem` (Checker.php:101). Complex expressions are rejected only when `forbidComplexExpressions()` is true (:116-120). For any attribute that contains `.`, the existence check returns early (:146-149). The permission check, if enabled, verifies only that the part before `.` is a relation and that the part after it is not on the forbidden list (:171-196).
3. `ItemGeneralConverter::processEquals` returns `[$attribute . '=' => $value]` (:681-686).
4. `getWherePartItem`: `splitWhereLeftItem` strips the operator (:2560). Then `Util::isComplexExpression($field)` routes to `convertComplexExpression` (:2564-2565).
5. With no `:` present, `convertComplexExpression` calls `getFunctionArgumentPart` on the whole string (:1229).
6. `getFunctionArgumentPart`:
   - `explode('.')` splits the string (:1302-1303).
   - `relName` passes through the strict `sanitize` (:1308).
   - If the part after the dot starts with `#`, it passes only through `sanitizeSelectAlias` (:1314-1318).
   - It is then concatenated as `relName . '.' . part` and wrapped by `quoteColumn` (:1331), which returns its input unchanged (:228-231).
   - The same raw emission happens for undotted `#…` arguments (:1356-1357).
7. `composeSelectQuery` inserts the result into `WHERE` (:3481-3482).

**Relevant code snippets**
```php
        if (!empty($attribute)) {
            $isAlias = str_starts_with($attribute, '#');

            /** @noinspection PhpDeprecationInspection */
            $attribute = $isAlias ?
                $this->sanitizeSelectAlias($attribute) :
                $this->sanitize($attribute);
        }
```
```php
        if ($relName) {
            $part = $this->quoteColumn($relName . '.' . $part);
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

**Existing security controls**
- `sanitizeSelectAlias` uses an allow-list that also strips `#` itself.
- `forbidComplexExpressions`, when set; `SelectBuilder::withStrictAccessControl` sets it (SelectBuilder.php:217-224).
- Relation names pass through `sanitize`.
- Values pass through `PDO::quote` (:2295).

**Potential exploitation mechanism**

The alias allow-list keeps single and double quotes, spaces, commas, parentheses, `-` (so `--` comments are possible), and CR/LF. Nothing then quotes the result as an identifier. A where attribute of the form `<relation>.#<text>` would therefore put `<text>` into the WHERE clause verbatim, apart from removed characters, `.` (lost through `explode`) and `:` (diverted to function parsing). That character set is enough for boolean or time-based conditions built from SQL keywords, function calls, string literals and `IN (…)`.

**Conditions required for exploitation**
1. `QueryUtil::isComplexExpression()` must return true for strings that contain `.` or `#`. This is needed at both :2564 and Checker :117, and the code is not attached.
2. The request path must allow complex expressions (`forbidComplexExpressions()` false). If `Record\Service::find` uses `withStrictAccessControl()` and `isComplexExpression` treats `.` as complex, the standard list endpoint blocks this path. Other entry points (related lists, export, mass actions, custom endpoints, the `select` parameter) need to be checked.
3. `QueryUtil::getAllAttributesFromComplexExpression` must not reject the token.
4. The MySQL/MariaDB composer subclass must not override `quoteColumn` or `sanitizeSelectAlias`.

**Suggested verification procedure**
1. Read `ORM/QueryComposer/Util.php` (`isComplexExpression`, `getAllAttributesFromComplexExpression`, `parseArgumentListFromFunctionContent`) and the MySQL composer subclass.
2. Enumerate every caller of `SelectBuilder` and `Where\Applier` that handles request data without `withStrictAccessControl()` / `withComplexExpressionsForbidden()`.
3. Write a unit test that feeds `getWherePart()` a key of the form `relation.#text with spaces and 'quotes'=` and assert on the composed SQL text.
4. If a reachable path exists, confirm with a time-based, non-destructive condition in a lab database.

**Suggested remediation**
- Quote alias identifiers with `quoteIdentifier` and an allow-list of `[A-Za-z0-9_]`.
- Only accept `#alias` references that match aliases defined in the current query's `select`.
- In `Checker::checkAttributeExistence`, validate the foreign attribute on the foreign entity instead of returning early (the existing `@todo`).
- Reject `#` in request-supplied attributes outright.

**Missing information:** `QueryComposer\Util`, `MysqlQueryComposer`, `Record\Service::find` and the other where-consuming services, `Select\Applier` (for `select`), and `SearchParams::fromRaw`.

**Initial assessment:** Requires further investigation. The raw-emission sink is clearly in the code, but whether user input can reach it depends on omitted helper code and on which endpoints relax the complex-expression ban.

---

## SQLI-2: Full-text filter round trip through the expression parser

**File and lines**
- `Text/Applier.php`: 66-89
- `DefaultDataComposer.php`: 86-111, 121-159
- `BaseQueryComposer.php`: 1198-1230, 1260-1279, 905-915
- `GlobalSearch/Service.php`: 153-157, 171-176, 199-206

**Source of untrusted input:** `textFilter` (SearchParamsFetcher.php:151-152) and `q` (:145-149, :252), plus global-search `q` (Service.php:157). Any authenticated user controls them.

**Data-flow path from source to sink**
1. `Text\Applier::apply` strips an optional `ft:` prefix and calls `composeFullTextSearchData($filter)` (:71-76).
2. `DefaultDataComposer::prepareFilter` removes `(` and `)` and normalizes `* + - " %`. It does not handle `'`, `\`, `,`, `#` or `:` (:121-159).
3. The raw string is passed as an argument to `ExpressionUtil::composeFunction($function, ...$argumentList)` (:104-111). That code is not attached, but it presumably serializes the string into expression text.
4. The expression is used in ORDER BY and WHERE (Applier.php:122-147). The composer then re-parses the expression text with `Util::parseArgumentListFromFunctionContent` (:1219). Each argument goes to `getFunctionArgumentPart`, where string literals are unescaped (:1270-1276) and passed through `quote()` (:1278).
5. The MATCH text is built at :910-915.

**Relevant code snippets**
```php
        $argumentList = array_merge(
            array_map(fn ($item) => Expression::column($item), $columnList),
            [$preparedFilter]
        );
```
```php
            $string = $isSingleQuote ?
                str_replace("\\'", "'", $string) :
                str_replace('\\"', '"', $string);

            return $this->quote($string);
```

**Existing security controls**
- The final literal passes through `PDO::quote`.
- Function names pass through `sanitize` and an allow-list (:893-903).
- Parentheses are removed from the filter.

**Potential exploitation mechanism**

Safety depends on serialization by `stringifyArgument` and parsing by `parseArgumentListFromFunctionContent` and `isArgumentString` being exact inverses. Backslashes are not visibly handled: the parser unescapes `\"` and `\'`, but nothing shown escapes a `\` itself. A filter ending in, or containing, `\` followed by a quote could therefore make the parser misjudge where the string ends and split the filter on its commas. Fragments would then be processed as non-string arguments:
- a fragment containing `:` becomes a nested function,
- a fragment starting with `#` takes the raw alias path from SQLI-1,
- anything else is reduced to `[A-Za-z0-9_]`.

Separately, MATCH boolean-mode operators are deliberately user-controllable. That is not SQL injection.

**Conditions required for exploitation:** An authenticated user, an entity with full-text search configured (or the LIKE filter path), and an escaping mismatch in the omitted helpers.

**Suggested verification procedure**
- Write a property test: for random strings, including `\`, `'`, `"`, `,`, `#`, `:`, check that `parseArgumentListFromFunctionContent(stringifyArgument(s))` returns exactly one string argument equal to `s`.
- Assert on the composed SQL for filters such as `abc\`, `a\",b`, and `x,#y`.
- Review `Text\Filter` (the LIKE path) separately.

**Suggested remediation:** Pass user values into expressions as bound values or a dedicated value node, for example `Expr::value()`, rather than as serialized text to be re-parsed. If text serialization stays, escape backslashes symmetrically.

**Missing information:** `ORM/Query/Part/Expression/Util.php`, `ORM/QueryComposer/Util.php`, `Select/Text/Filter/*`, and how `SearchParams` maps `q`.

**Initial assessment:** Requires further investigation. User text crosses a serialize-then-parse boundary whose escaping code is not attached.

---

## SQLI-3: `{value}` substituted into expression-typed custom where clauses

**File and lines:** `BaseQueryComposer.php`: 2582-2589, 2795-2865, 2871-2893, 2675-2682

**Source of untrusted input:** `where[].value` for attributes whose metadata defines a custom `where` with `whereClause`.

**Data-flow path from source to sink:** `getWherePartItem` → `getWherePartItemCustom` (:2589) → `applyValueToCustomWhereClause` (:2812). There, string right-hand sides receive `(string) $value` (:2880). If the metadata key ends with `:`, `getWherePart` treats the right-hand side as an expression (`isNotValue`, :2554-2558) and passes it to `convertComplexExpression` (:2680).

**Relevant code snippets**
```php
            } else if (is_string($right)) {
                if (!is_array($value)) {
                    $right = str_replace('{value}', (string) $value, $right);
                }
```
```php
            $expressionSql = $this->convertComplexExpression($entity, $value, false, $params);
```

**Existing security controls:** The string `sql` variant uses `stringifyValue` → `quote()` (:2864). Left-key substitution uses `stringifyArgument` (:2887). Expression arguments are sanitized or quoted (see SQLI-1 for the alias exception).

**Potential exploitation mechanism:** Only possible if some metadata entry combines `'expr:' => '…{value}…'`. Then the user value becomes expression text rather than a literal.

**Conditions required for exploitation:** Such metadata exists, which is unknown. An authenticated user can filter on that field.

**Suggested verification procedure:** Grep `entityDefs` for `where` definitions whose `whereClause` keys end with `:` and whose values contain `{value}`.

**Suggested remediation:** Substitute values only as typed value nodes, never into expression strings.

**Missing information:** Metadata `entityDefs.*.fields.*.where`.

**Initial assessment:** Likely false positive. Reaching the sink requires an unusual metadata pattern that the attached code does not show.

---

## SSTI-1: LightnCandy compilation of user-authored email templates

**File and lines**
- `Processor.php`: 159-178, 412-419
- `Htmlizer.php`: 100-159, 808-848, 1034-1043

**Source of untrusted input:** `EmailTemplate.body` and `subject`. Any user with ACL rights to create or edit email templates controls them, which is not necessarily an admin.

**Data-flow path from source to sink**
1. `Processor::process` reads `$template->getBody()` (:160).
2. If a parent exists and the text contains `{{` and `}}`, it calls `$htmlizer->render($parent, $body, …)` (:164-177).
3. `Htmlizer::render` calls `prepare()` (:111), then `LightnCandy::compile($template, …)` (:113-116), then `LightnCandy::prepare($code)` (:125), which turns the generated PHP into a closure. Finally it calls `$renderer($data)` (:159).

**Relevant code snippets**
```php
        $code = LightnCandy::compile($template, [
            'flags' => Flags::FLAG_HANDLEBARSJS | Flags::FLAG_ERROR_EXCEPTION,
            'helpers' => $helpers,
        ]);
```
```php
        $data['__injectableFactory'] = $this->injectableFactory;
        $data['__config'] = $this->config;
        $data['__dateTime'] = $this->dateTime;
        $data['__metadata'] = $this->metadata;
        $data['__entityManager'] = $this->entityManager;
        $data['__language'] = $this->language;
        $data['__serviceFactory'] = $this->serviceFactory;
        $data['__log'] = $this->log;
```

**Existing security controls**
- Placeholder values from `processText` are substituted after Handlebars rendering (:181-205), so entity data is not compiled. That is good.
- Helper names are fixed or come from metadata (:850-870).
- `FLAG_HANDLEBARSJS` presumably does not enable `FLAG_METHOD`, but this needs checking.

**Potential exploitation mechanism**
- Template text is converted to PHP source and evaluated. Any flaw in LightnCandy's escaping of template-derived literals during code generation (string parameters, hash values, block or partial names) would execute code on the server.
- Independently, service objects such as the entity manager, injectable factory, config and service factory sit in the root context. A template can reference them, for example through `@root.__config`. Whether their properties or methods can be reached depends on the LightnCandy flags and runtime lookup rules.

**Conditions required for exploitation:** A user with edit access to an email template, a send or preview action with a parent record, and `emailTemplateHtmlizerDisabled` not set.

**Suggested verification procedure**
- Confirm exactly which flags `FLAG_HANDLEBARSJS` expands to in the bundled LightnCandy, and whether object property or method access is possible.
- Fuzz `LightnCandy::compile` with templates whose literals contain `'`, `\`, `$`, `{`, `?>` and newlines. Run `php -l` on the generated code and diff it against the expected structure, without calling `prepare`.
- Check whether the `__*` objects expose public properties.

**Suggested remediation**
- Do not place service objects in template data. Give custom helpers a separate, non-template-visible channel.
- Cache compiled templates per template version.
- Restrict Handlebars in email templates to trusted roles, or use a runtime interpreter (Handlebars.js-style) rather than code generation.

**Missing information:** The bundled LightnCandy version and source, the `Helper\Data` classes, and who may edit `EmailTemplate` under default roles.

**Initial assessment:** Requires further investigation. The design compiles user text into executed PHP and exposes privileged objects, but no concrete escape flaw is visible in the attached code.

---

## HTMLI-1: Unescaped attribute values in Htmlizer helpers

**File and lines:** `Htmlizer.php`: 607-646 (`imageTag`), 766-805 (`checkboxTag`)

**Source of untrusted input:** Helper arguments. A template may bind them to entity data (`{{imageTag someField width=otherField}}`), and that data may come from external sources such as web-to-lead.

**Data-flow path from source to sink:** Template → helper args or hash → string interpolation → `LightnCandy\SafeString` (marked as safe, so it is not escaped) → rendered email or PDF HTML.

**Relevant code snippets**
```php
                if ($width) {
                    $attributesPart .= " width=\"$width\"";
                }
```
```php
                $html = "<img src=\"?entryPoint=attachment&id=$id\"$attributesPart>";
```
```php
                $css = "font-family: zapfdingbats; color: $color";
```

**Existing security controls:** `$id` must be a string (:622). There is no HTML encoding.

**Potential exploitation mechanism:** A data-bound argument containing `"` breaks out of the attribute and injects markup into the generated email or PDF. When the email is viewed inside Espo, the body goes through DOMPurify (wysiwyg.js:294), which limits the impact to HTML injection in external mail clients or PDFs.

**Conditions required for exploitation:** A template author must bind helper arguments to attacker-influenced fields.

**Suggested verification procedure:** Render a test template that binds `imageTag` arguments to a field containing `"` and inspect the output.

**Suggested remediation:** Run `htmlspecialchars(…, ENT_QUOTES)` on `$id`, `$width`, `$height` and `$color`, and validate width and height as numeric.

**Missing information:** Typical template usage, and the PDF engine's handling of injected markup.

**Initial assessment:** Requires further investigation. The encoding gap is real, but reaching it depends on how templates are written.

---

## HTMLI-2: Raw placeholder substitution in email templates

**File and lines:** `Processor.php`: 181-205, 262-288, 207-208, 222-231

**Source of untrusted input:** Field values of the parent, related, found-by-address and User entities, for example lead fields captured from public forms.

**Data-flow path from source to sink:** `processText` calls `formatter->formatAttributeValue($entity, $attribute, !$isHtml)` (:275), then `str_replace('{Type.attr}', $value, $text)` (:287). This runs once per entity in sequence (:181-205), then `processPlaceholders` runs (:207-208).

**Relevant code snippets**
```php
            $value = $this->formatter->formatAttributeValue($entity, $attribute, !$isHtml);
```
```php
            $text = str_replace('{' . $type . '.' . $variableName . '}', $value, $text);
```

**Existing security controls:** Unknown. They depend on whether `Formatter` HTML-encodes values when `isHtml` is true.

**Potential exploitation mechanism**
1. If values are not encoded, HTML can be injected into outgoing HTML email.
2. A value inserted for one entity can contain `{OtherEntity.field}` or `{placeholder}` text, which later iterations and `processPlaceholders` then expand. This is second-order placeholder injection, which can pull in fields the template author did not intend.

**Conditions required for exploitation:** An attacker-controlled field value on a record that is used as a parent or target for templated email.

**Suggested verification procedure:** Read `Tools/EmailTemplate/Formatter.php`. Render a template for a lead whose name contains HTML and `{User.emailAddress}`.

**Suggested remediation:** Encode values for HTML templates. Do all substitution in a single pass with a callback, so inserted values are never rescanned.

**Missing information:** `Formatter.php` and the placeholder providers.

**Initial assessment:** Requires further investigation. The re-substitution pattern is visible, but whether values are encoded is in code that was not attached.

---

## XSS-1: Defects in the regex sanitizer `moderateSanitizeHtml`

**File and lines**
- `view-helper.js`: 787-818, 826-881
- `wysiwyg.js`: 84-85, 266-306, 308-316, 600-602, 612-614, 415-418
- `wysiwyg/detail.tpl`: 7

**Source of untrusted input:** The HTML value of any WYSIWYG field, for example `KnowledgeBaseArticle.body`, written by a user with edit rights.

**Data-flow path from source to sink**
- Display: `getValueForDisplay` → `sanitizeHtml` (:277). If `htmlPurificationDisabled` is set, this calls `sanitizeHtmlLight` → `moderateSanitizeHtml` (:290-291, :304-306) → `{{{value}}}` (detail.tpl:7). With `useIframe`, the path instead goes `getValueForIframe` → `documentElement.write` (:415-418).
- Edit: `getValueForEdit` → `moderateSanitizeHtml` when `htmlPurificationForEditDisabled` is set (:311-313) → `this.$summernote.html(contents)` (:614).

**Relevant code snippets**
```js
        value = value.replace(/<\/?(script)[^><]*>/gi, '');
        value = value.replace(/<[^><]*([^a-z]on[a-z]+)=[^><]*>/gi, function (match) {
            return match.replace(/[^a-z]on[a-z]+=/gi, ' data-handler-stripped=');
        });
```
```js
    stripEventHandlersInHtml(html) {
        let j; // @todo Revise.

        function stripHTML() {
            html = html.slice(0, strip) + html.slice(j);
            j = strip;
```
```js
                for (let j = i; j < html.length; j++){
```
```js
        value = value.replace(/href=" *javascript:(.*?)"/gi, () => {
```

**Existing security controls:** The regex filters above. The default path uses DOMPurify instead. ClientManager.php:106 sets a CSP of `script-src 'self' 'nonce-…' 'unsafe-eval'`, which blocks inline scripts, event handlers and `javascript:` URLs, unless it is disabled with `clientCspDisabled` or `clientSecurityHeadersDisabled`.

**Potential exploitation mechanism.** The following gaps are visible in the code:
- **Ineffective handler stripping.** `stripHTML` closes over the outer `j`, which is `undefined` on the first call. The loop declares its own block-scoped `let j`. The first strip therefore computes `html.slice(0, strip) + html.slice(undefined)`, which duplicates the content instead of removing the handler.
- **Whitespace before `=`.** The handler regex requires `=` immediately after the attribute name. HTML allows whitespace there, as in `onX =`.
- **Nested tags rebuild themselves.** Tag removal is single-pass and keeps inner text, so a nested pattern such as `<scr<script>ipt>` becomes a script tag again after one removal.
- **`javascript:` filter is narrow.** It only matches quoted `href`/`src` with leading spaces. It misses unquoted values, entity-encoded schemes, tab or newline prefixes, `formaction`, `action`, `xlink:href`, and `<svg>`/`<math>` contexts.
- **Execution sinks.** jQuery `.html()` (:614) executes `<script>` elements. The detail iframe is same-origin and has no `sandbox` attribute (detail.tpl:4).

**Conditions required for exploitation**
- A field view or field parameter that sets `htmlPurificationDisabled` or `htmlPurificationForEditDisabled`. Neither is set in the attached code; the default is DOMPurify.
- An author with edit rights and a victim who views the record.
- Script execution additionally requires CSP to be disabled, or a same-origin script gadget. For example, check whether the attachment entry point serves uploaded files with a script MIME type, which `'self'` would allow.

**Suggested verification procedure**
1. Grep the client for `htmlPurificationDisabled = true` and `htmlPurificationForEditDisabled`, and check field-param mappings, especially for KB body and the email template body.
2. Unit-test `moderateSanitizeHtml` against a standard XSS filter-evasion corpus and compare with DOMPurify.
3. Test with CSP on and off, and check the content type the attachment entry point serves.

**Suggested remediation**
- Replace `moderateSanitizeHtml` with DOMPurify, using a permissive configuration if formatting must be kept.
- Remove `stripEventHandlersInHtml`, or fix the variable scoping.
- Add `sandbox="allow-same-origin allow-popups"` (without `allow-scripts`) to the iframe.

**Missing information:** Which views or fields enable the light sanitizer, the Bull view rendering method, and the attachment entry point response headers.

**Initial assessment:** Requires further investigation. The sanitizer defects are visible in the code, but whether any field uses the light sanitizer is not shown.

---

## XSS-2: Template Manager title rendered raw from a route option

**File and lines**
- `router.js`: 128-131, 453-477, 536-537, 622-626
- `admin.js`: 36-42, 275-278
- `index.js`: 96-102, 105-133
- `edit.js`: 69-90, 93-129
- `edit.tpl`: 2
- `language.js`: 96-131

**Source of untrusted input:** `location.hash`, for example a crafted `#Admin/templateManager/name=…` link sent to an admin.

**Data-flow path from source to sink**
1. The `:controller/:action/:options` route calls `_action` → `_parseOptionsParams` (:536-537), which produces `options.name`.
2. `actionTemplateManager` passes `{name}` (admin.js:276-278).
3. `index.js` sets `this.selectedTemplate = this.options.name` and calls `selectTemplate` → `createRecordView` (:96-133).
4. `edit.js` splits the name on `_` into `name` and `scope` (:72-82) and builds `this.title = this.translate(this.name, 'templates', 'Admin')` plus the translated scope (:86-89).
5. For unknown keys, `Language.get` falls back to returning the input unchanged, `if (scope === 'Global') return name;` (language.js:105-107, 126-128). So the attacker string becomes the title.
6. `edit.tpl:2` renders `<h4>{{{title}}}</h4>`.

**Relevant code snippets**
```js
        this.title = this.translate(this.name, 'templates', 'Admin');
        if (this.scope) {
            this.title += ' · ' + this.translate(this.scope, 'scopeNames');
        }
```
```html
    <h4>{{{title}}}</h4>
```

**Existing security controls (constraints)**
- `Backbone.history.getHash` uses `decodeFragment`, which is `decodeURI`. That leaves `%3D` and `%26` encoded, and `_parseOptionsParams` splits on `&` and `=`. The payload therefore cannot contain `=` or `&`, which rules out HTML attributes and entities. Literal tags such as `<script>`, `<style>` and `<svg>` remain possible.
- `_` splits the value into two pieces.
- `edit.js` renders only after `getTemplate` succeeds (:70, :93-129). If the backend rejects unknown names, the title is never shown.
- The Admin controller requires the victim to be an admin (admin.js:36-42).
- CSP blocks inline `<script>`.
- `index.js:116` puts `name` into a jQuery selector. Invalid syntax only throws an error.

**Potential exploitation mechanism:** An admin opens a crafted link. Markup is injected into the page header. That is HTML injection, useful for UI redressing or CSS-based tricks. Script execution would require markup without attributes, a sink that executes scripts (jQuery `.html()` does) and a CSP bypass, so it is unlikely.

**Conditions required for exploitation:** Admin victim, user interaction, a backend that returns success for an unknown name, and, for script execution, CSP disabled.

**Suggested verification procedure:** Read `TemplateManager::getTemplate` (backend) for unknown names. In a lab, open `#Admin/templateManager/name=<i>x</i>` and look for italic text in the header. Check how the Bull view inserts HTML.

**Suggested remediation:** Change `edit.tpl:2` to `{{title}}`. Validate `name` against the `templateDataList` keys before use.

**Missing information:** The backend `TemplateManager` controller and service, and the Bull rendering internals.

**Initial assessment:** Requires further investigation. The raw sink and the fallback that echoes input are visible, but rendering depends on backend behavior and the character set limits impact.

---

## XSS-3: Inbound email HTML in a non-sandboxed same-origin iframe

**File and lines:** `wysiwyg.js`: 355-418, 600-602; `body.js`: 33-35, 156-174, 189-229; `DefaultImporter.php`: 93-119, 427-459

**Source of untrusted input:** The HTML body, subject and From name of external, unauthenticated email received over IMAP.

**Data-flow path from source to sink**
1. The body is set by the Parser, which is not attached. DefaultImporter :93-103 sets only the subject and status.
2. `EmailBodyFieldView` has `useIframe = true` (:33).
3. `getValueForIframe` → `super.getValueForIframe` → `sanitizeHtml` → DOMPurify (wysiwyg.js:294, :601).
4. `processQuotePart` assigns `container.innerHTML = contents` and later returns `container.innerHTML` (body.js:190-228). The sanitized output is re-parsed and re-serialized.
5. `documentElement.write(…)` writes it into the iframe (wysiwyg.js:415-418).

**Relevant code snippets**
```js
        const container = document.createElement('div');
        container.innerHTML = contents;
```
```js
        documentElement.write(documentHtml);
```

**Existing security controls:** DOMPurify with its default configuration (`htmlPurificationDisabled` is not set in `body.js`) and CSP, which the about:blank iframe inherits.

**Potential exploitation mechanism**
- Mutation XSS is possible in principle: DOMPurify's output is re-serialized and then parsed in a different context (`<head>…</head><body>…` via `document.write`).
- The iframe lacks `sandbox`, so any sanitizer bypass runs with the CRM's origin.
- `fromString`/`subject` are stored raw (DefaultImporter.php:432-434, :102-103). The list templates that render them are not attached.

**Conditions required for exploitation:** A DOMPurify bypass (dependency issues are out of scope) or an unescaped list-view template.

**Suggested verification procedure**
- Review the list and detail templates for the Email `subject`, `fromString` and `fromName` fields for `{{{`.
- Run DOMPurify mXSS test corpora through `sanitize` → `innerHTML` round trip → `document.write`.

**Suggested remediation:** Add `sandbox` to the iframe without `allow-scripts`. Avoid re-serializing after sanitizing (sanitize last). Consider `srcdoc` with `sandbox`.

**Missing information:** The `Mail/Parser` implementation and the Email list field views and templates.

**Initial assessment:** Likely false positive. The default sanitizer path applies, and the remaining risk is defense in depth.

---

## XSS-4: Note.post re-parsed after DOMPurify

**File and lines:** `post.js`: 47-110; `view-helper.js`: 702-730; `text/detail.tpl`: 6

**Source of untrusted input:** `Note.post` (any user able to post) and `Note.data.mentions`. Whether users can set `data` is not shown.

**Data-flow path from source to sink**
1. Mention keys are replaced with Markdown links (:66-73).
2. `transformMarkdownText` escapes `<`, runs `marked`, then `DOMPurify.sanitize` (:706-718).
3. `DOMParser` parses the result (:77), the DOM is modified (:79-105), and `body.innerHTML` is returned (:107-109).
4. The template renders it with `{{{htmlValue}}}`.

**Relevant code snippets**
```js
        text = DOMPurify.sanitize(text, {}).toString();
```
```js
        const body = new DOMParser().parseFromString(html, 'text/html').body;
```

**Existing security controls:** `<` is escaped before Markdown parsing. DOMPurify runs with defaults (which strip `javascript:`). Avatar HTML is built with jQuery `.attr()`. The `mailto` rewrite captures only `[^"]*` from a serialized attribute.

**Potential exploitation mechanism:** Only mutation XSS through the parse → serialize → parse cycle after sanitizing. A selector injection through `id` (:91) would only throw an error.

**Conditions required for exploitation:** A DOMPurify or mXSS bypass.

**Suggested verification procedure:** Confirm on the server that `Note.data` is read-only for API clients. Run an mXSS corpus through the post pipeline.

**Suggested remediation:** Do the mention decoration before sanitizing, or sanitize the final HTML again. Use `CSS.escape(url)` in the selector.

**Missing information:** The Note record service and hooks that compute `data.mentions`.

**Initial assessment:** Likely false positive. The sanitizer runs on all user content, and only a theoretical re-serialization concern remains.

---

## XSS-5: Unsubscribe entry point data in an inline script

**File and lines:** `Unsubscribe.php`: 59-107; `UnsubscribeService.php`: 233-278, 290-337; `ActionRenderer.php`: 79-98; `ClientManager.php`: 231-276; `main.html`: 29

**Source of untrusted input:** The `id`, `emailAddress` and `hash` query parameters. This page requires no login.

**Data-flow path from source to sink:** `display()` builds `actionData` (:75-78, :102-106) → `Json::encode($data)` is placed in `$script` (:79-91) → `{{runScript}}` is replaced in `main.html` inside a nonced `<script>` (ClientManager :270-276).

**Relevant code snippets**
```php
        $this->display($response, [
            'emailAddress' => $emailAddress,
            'hash' => $hash,
            'isSubscribed' => $this->unsubscribeService->isSubscribedWithHash($emailAddress, $hash),
        ]);
```
```php
        if ($hash2 !== $hash) {
            throw new NotFound();
        }
```

**Existing security controls**
- The array argument is evaluated before `display()`, so an invalid hash (:324-328) or an unknown queue item (:295-297, :312-314) throws NotFound and nothing is rendered.
- JSON encoding. Default `json_encode` escapes `/`, so `</script>` cannot appear unless `Json::encode` sets `JSON_UNESCAPED_SLASHES`.

**Potential exploitation mechanism:** Breaking out of the script would need `</script>` in a value that passes the hash check, which means a stored email address the server validated. One side effect is also visible: placeholders are substituted in order, so `{{…}}` text inside `runScript` would itself be expanded by later keys. Here that only exposes server-side values.

**Conditions required for exploitation:** Forging the hash, or a stored address containing script-breaking characters.

**Suggested verification procedure:** Check the `Json::encode` flags and `Hasher` (is it keyed with a secret?). Test whether other `ActionRenderer` callers pass unvalidated request data.

**Suggested remediation:** Encode with `JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT`. Do the `main.html` substitution in a single pass.

**Missing information:** `Utils/Json.php`, `Utils/Hasher.php`, and `ActionRenderer\Params`.

**Initial assessment:** Likely false positive. Untrusted values cannot reach rendering without a valid server-side record or hash.

---

## Code areas examined and judged safe (based on attached code)

- **`orderBy` / `order` (F2):**
  - Order/Applier.php:68-79 rejects non-strings and any `.` or `:`, and :172-176 requires an existing attribute.
  - The composer clamps the direction to ASC/DESC (BaseQueryComposer.php:2211-2223) and builds paths with `sanitize` (:2440).
  - The `LIST:` branch (:2198) cannot be reached from request data.
  - Metadata `order` SQL receives only the clamped direction (:1417, :1424).
  - An unrelated functional bug: Applier.php:147 compares `$order !== Attribute::ID`, where `$orderBy` was probably meant.
- **Where values (F1, values only):** All scalar values go through `quote()`, which uses `PDO::quote` for strings and `strval` for int/float/bool (:2277-2296). Arrays are quoted element by element (:2651-2672), and `null` maps to IS NULL. `LAST_X_DAYS` and similar use `intval` (ItemGeneralConverter.php:1012 ff.). Timezones go through `new DateTimeZone` with exception handling (:1685-1689). Link and column filters take identifiers from metadata or ORM definitions.
- **LIKE helpers (`contains`/`startsWith`):** User `%` and `_` act as wildcards, which is not SQL injection.
- **Stream parameters (input 7):** `after` and `beforeNumber` become typed where items on constant attributes, with quoted values (Stream.php:170-202). `filter` becomes a named primary filter, and `skipOwn` is a constant.
- **maxSize / offset:** `intval`, plus an integer type check in the JSON path (SearchParamsFetcher.php:122-128, :183-185).
- **Pusher `authToken` / `userId` in shell (:387-388, :414):** Reduced to `[a-zA-Z0-9-]`, so no shell metacharacters. Only option injection into Espo's CLI parser (leading `-`) remains, as noted in CMDI-1.
- **Htmlizer `x-if` / `iterate` processing (:918-1029):** The XPath query uses a constant attribute name, so there is no XPath injection. The template author already controls the content.
- **DefaultImporter queries:** `messageId`/`in-Reply-To` lookups use where arrays with quoted values (:549-552). Date headers are parsed with `new DateTime` inside try/catch.
- **GlobalSearch `VALUE:` select items (Service.php:167-168):** Values come from admin config and are validated against `scopes` metadata.
- **View-helper `transformMarkdownText` (F4 base path):** `<` is escaped before Markdown, and DOMPurify runs before any raw insertion.
- **`getAvatarHtml`, `options`, `dropdownItem`, `button` helpers:** These build markup with jQuery `.attr()` and `.text()`, or escape unless `html` is passed explicitly by a developer-authored template.

Not traced, because the code is not attached: `select` → `Select\Applier` (input 5; relevant to SQLI-1), `primaryFilter`/`boolFilterList` factory resolution (input 6), admin-only entity and field labels (input 12), `QueryComposer\Util`, `Expression\Util`, `MysqlQueryComposer`, `SearchParams::fromRaw`, `Mail\Parser`, `EmailTemplate\Formatter`, and the WebSocket categories metadata.
