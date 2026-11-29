## Role
You are an experienced application security researcher performing a source-code security review of an
open-source web application. You work carefully, cite exact code, and separate what the code proves from
what you suspect.

## Application
EspoCRM 9.0.0 (commit edc39c229c67cfe2198bed98a229a3719aeb01b2), an open-source CRM. PHP back end with a
JSON REST API, MariaDB database, and a JavaScript single-page client. The source files for this review are
attached below. Each file is given with its repository path, and every line is prefixed with its line
number. Some large files are excerpts: they keep their original line numbers, and every omitted block is
marked "... lines X-Y omitted ...". Do not assume what the omitted lines contain; if you need them, say so
under "Missing information".

## Scope
Analyse ONLY these vulnerability classes:
- SQL injection and NoSQL injection
- OS command injection
- Other injection where untrusted input is interpreted by an interpreter or engine (for example
  server-side template injection, LDAP or XPath injection if applicable)
- Cross-site scripting: reflected, stored and DOM-based

Out of scope: authentication, authorization, access control, IDOR, CSRF, denial of service, configuration
and dependency-version issues, and any other class. Do not report them.

## Analysis requirements
1. Identify the externally controlled inputs that reach the attached code.
2. Trace each input through the application, step by step, to where it is used.
3. Identify the potentially dangerous sinks (SQL composition, command execution, template compilation or
   rendering, HTML or DOM insertion, script contexts).
4. Examine the security controls on each path (parameterization, quoting, allow-lists, escaping,
   sanitizers, encoding) and judge whether they are sufficient for that sink and context.
5. Decide whether the input can influence query structure, command execution, template evaluation or
   browser script execution.
6. Distinguish clearly between a candidate whose full path is supported by the code and a suspicious code
   pattern. No finding is a confirmed vulnerability at this stage: confirmation requires independent
   verification and testing, which is outside this review.
7. State what additional information or testing is needed to verify each finding.

If you cannot establish the complete path from source to sink with the attached code, say exactly which
information is missing. Do not invent files, functions, line numbers or call paths. Only cite line numbers
that appear in the attached code.

## Required output format
Start with a summary table: ID | Vulnerability type | File:lines | Source | Sink | Your confidence
(code-supported candidate / suspicious pattern / unlikely) | Initial assessment (Potentially valid /
Likely false positive / Requires further investigation). Do not label any finding as confirmed.

Then, for each finding:
- **ID and vulnerability type**
- **File name and exact line numbers**
- **Source of untrusted input** (who controls it and how)
- **Data-flow path from source to sink** (each step with file:line)
- **Relevant code snippets** (copied exactly from the attached code)
- **Existing security controls**
- **Potential exploitation mechanism**
- **Conditions required for exploitation** (privileges, configuration, victim action)
- **Suggested verification procedure**
- **Suggested remediation**
- **Missing information** (if any part of the path could not be established)
- **Initial assessment**: Potentially valid / Likely false positive / Requires further investigation, with
  one sentence of justification

Finish with a short list of code areas you examined and judged safe, with the reason for each.

## Additional application context (from reconnaissance)

APPLICATION CONTEXT – EspoCRM 9.0.0 (commit edc39c229c67cfe2198bed98a229a3719aeb01b2)

Architecture
- PHP (>= 8.2) back end, REST API under /api/v1/ (Slim 4 routing) -> controllers -> Record services.
- Own ORM: Select Builder (Core/Select/*) -> ORM QueryComposer (ORM/QueryComposer/BaseQueryComposer.php)
  builds SQL text for MariaDB 10.11. Values are passed through PDO::quote() and concatenated into the
  SQL string (no prepared-statement parameters). Identifiers are checked against entity metadata.
- Front end: single-page app (Backbone + Handlebars 4.7 + jQuery). In Handlebars, {{x}} is escaped and
  {{{x}}} inserts raw HTML. Markdown: marked 4 + DOMPurify 2.5.6 (client/src/view-helper.js).
  WYSIWYG fields: Summernote; values are cleaned either with DOMPurify or with the regex function
  moderateSanitizeHtml (view-helper.js), depending on field options.
- Server-side templating: LightnCandy (Handlebars for PHP) in Core/Htmlizer/Htmlizer.php for email and PDF
  templates.
- Inbound email is fetched over IMAP (Core/Mail/Importer/DefaultImporter.php); the senders are external and
  unauthenticated.
- Optional WebSocket daemon (Core/WebSocket/Pusher.php), disabled in the default installation.

Externally controlled inputs
1  where[] / whereGroup (GET /api/v1/{Entity})  -> SearchParamsFetcher.php:105 -> Where/Checker.php -> Where/ItemGeneralConverter.php -> SQL WHERE
2  orderBy / order                              -> SearchParamsFetcher.php:130-142 -> Order/Applier.php -> SQL ORDER BY
3  textFilter                                   -> SearchParamsFetcher.php:151 -> Text/Applier.php -> LIKE / MATCH ... AGAINST
4  q (quick / global search)                    -> SearchParamsFetcher.php:145 ; Tools/GlobalSearch/Service.php:157
5  select                                       -> SearchParamsFetcher.php:167-170 -> SELECT list
6  primaryFilter, boolFilterList                -> SearchParamsFetcher.php:155-160 -> named filter classes
7  stream after, filter, skipOwn, beforeNumber  -> Controllers/Stream.php:167-201
8  Note.post (POST /api/v1/Note; read at Core/Controllers/RecordBase.php:173-180)
                                                -> shown to other users as Markdown
9  KnowledgeBaseArticle.body (HTML)             -> client/src/views/fields/wysiwyg.js
10 Inbound email subject / fromName / HTML body -> Email list views + client/src/views/email/fields/body.js
11 EmailTemplate body / subject with {Entity.field} placeholders and {{handlebars}} -> Tools/EmailTemplate/Processor.php
12 Entity / field labels (admin only)           -> Controllers/EntityManager.php, Tools/FieldManager/FieldManager.php
13 location.hash (SPA router)                   -> client/src/router.js:104-138 (routes), 536-537 (_action), 453-476 (_parseOptionsParams)
14 WebSocket authToken / userId / topic (only if the daemon is enabled) -> Core/WebSocket/Pusher.php
15 Public entry points (no login): ?entryPoint=unsubscribe id / emailAddress / hash -> Modules/Crm/EntryPoints/Unsubscribe.php:61-63

Source-to-sink flows to examine (identified during reconnaissance; none of them is confirmed or ruled out)
F1  where[] -> Where/Checker.php:101-160 -> ItemGeneralConverter.php -> BaseQueryComposer::getWherePartItem (:2502) -> quote() (:2277)
F2  orderBy -> Order/Applier.php:57-200 -> BaseQueryComposer::getOrderExpressionPart (:2161), getOrderPart (:2251)
F3  q / textFilter -> Text/Applier.php:66-90 -> FullTextSearch/DefaultDataComposer.php:121-158 -> BaseQueryComposer.php:905-915 (MATCH ... AGAINST) / LIKE
F4  Note.post -> client/src/views/stream/fields/post.js:47-105 -> view-helper.js:702-730 (transformMarkdownText) -> {{{htmlValue}}} in client/res/templates/fields/text/detail.tpl
F5  KnowledgeBaseArticle.body -> client/src/views/fields/wysiwyg.js:270-300 -> {{{value}}} in client/res/templates/fields/wysiwyg/detail.tpl
F6  inbound email HTML body -> DefaultImporter.php:93-103 -> client/src/views/email/fields/body.js -> wysiwyg.js:355-420 (iframe rendering)
F7  EmailTemplate.body -> Tools/EmailTemplate/Processor.php:164-178 -> Core/Htmlizer/Htmlizer.php:100-128 (LightnCandy compile/render)
F8  #Admin/templateManager/name=... -> router.js:536-537, 453-476 -> controllers/admin.js:275-278
    -> views/admin/template-manager/index.js:96-130 -> views/admin/template-manager/edit.js:72-86 -> client/res/templates/admin/template-manager/edit.tpl:2
F9  WebSocket authToken / topic -> Pusher.php:381-390, 217-273 -> shell_exec (:414, :123)
F10 ?entryPoint=unsubscribe params -> Modules/Crm/Tools/MassEmail/UnsubscribeService.php:273-313 -> Core/Utils/Client/ActionRenderer.php:79-91
    -> Core/Utils/ClientManager.php:266-276 -> html/main.html:29 ({{runScript}})

Scope: injection (SQL, NoSQL, OS command, template, LDAP/XPath if applicable) and XSS (reflected, stored,
DOM). Out of scope: authentication, authorization, access control, IDOR.

# Source files (EspoCRM commit edc39c229c67cfe2198bed98a229a3719aeb01b2)

===== FILE: application/Espo/Core/Record/SearchParamsFetcher.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Record;
   31 | 
   32 | use Espo\Core\Exceptions\Forbidden;
   33 | use Espo\Core\Exceptions\BadRequest;
   34 | use Espo\Core\Utils\Config;
   35 | use Espo\Core\Api\Request;
   36 | use Espo\Core\Select\SearchParams;
   37 | use Espo\Core\Select\Text\MetadataProvider as TextMetadataProvider;
   38 | use Espo\Core\Utils\Json;
   39 | 
   40 | use InvalidArgumentException;
   41 | use JsonException;
   42 | 
   43 | class SearchParamsFetcher
   44 | {
   45 |     private const MAX_SIZE_LIMIT = 200;
   46 | 
   47 |     public function __construct(
   48 |         private Config $config,
   49 |         private TextMetadataProvider $textMetadataProvider
   50 |     ) {}
   51 | 
   52 |     /**
   53 |      * Fetch search params from a request.
   54 |      *
   55 |      * @throws BadRequest
   56 |      * @throws Forbidden
   57 |      */
   58 |     public function fetch(Request $request): SearchParams
   59 |     {
   60 |         try {
   61 |             return SearchParams::fromRaw($this->fetchRaw($request));
   62 |         } catch (InvalidArgumentException $e) {
   63 |             throw new BadRequest($e->getMessage());
   64 |         }
   65 |     }
   66 | 
   67 |     /**
   68 |      * @return array<string, mixed>
   69 |      * @throws BadRequest
   70 |      * @throws Forbidden
   71 |      */
   72 |     private function fetchRaw(Request $request): array
   73 |     {
   74 |         $params = $request->hasQueryParam('searchParams') ?
   75 |             $this->fetchRawJsonSearchParams($request):
   76 |             $this->fetchRawMultipleParams($request);
   77 | 
   78 |         $this->handleRawParams($params, $request);
   79 | 
   80 |         return $params;
   81 |     }
   82 | 
   83 |     /**
   84 |      * @return array<string, mixed>
   85 |      * @throws BadRequest
   86 |      */
   87 |     private function fetchRawJsonSearchParams(Request $request): array
   88 |     {
   89 |         try {
   90 |             return Json::decode($request->getQueryParam('searchParams') ?? '', true);
   91 |         } catch (JsonException) {
   92 |             throw new BadRequest("Invalid search params JSON.");
   93 |         }
   94 |     }
   95 | 
   96 |     /**
   97 |      * @return array<string, mixed>
   98 |      */
   99 |     private function fetchRawMultipleParams(Request $request): array
  100 |     {
  101 |         $params = [];
  102 | 
  103 |         $queryParams = $request->getQueryParams();
  104 | 
  105 |         $params['where'] = $queryParams['whereGroup'] ?? $queryParams['where'] ?? null;
  106 | 
  107 |         if ($params['where'] !== null && !is_array($params['where'])) {
  108 |             $params['where'] = null;
  109 |         }
  110 | 
  111 |         $params['maxSize'] = $request->getQueryParam('maxSize');
  112 |         $params['offset'] = $request->getQueryParam('offset');
  113 | 
  114 |         if ($params['maxSize'] === '') {
  115 |             $params['maxSize'] = null;
  116 |         }
  117 | 
  118 |         if ($params['offset'] === '') {
  119 |             $params['offset'] = null;
  120 |         }
  121 | 
  122 |         if ($params['maxSize'] !== null) {
  123 |             $params['maxSize'] = intval($params['maxSize']);
  124 |         }
  125 | 
  126 |         if ($params['offset'] !== null) {
  127 |             $params['offset'] = intval($params['offset']);
  128 |         }
  129 | 
  130 |         if ($request->getQueryParam('orderBy')) {
  131 |             $params['orderBy'] = $request->getQueryParam('orderBy');
  132 |         } else if ($request->getQueryParam('sortBy')) {
  133 |             // legacy
  134 |             $params['orderBy'] = $request->getQueryParam('sortBy');
  135 |         }
  136 | 
  137 |         if ($request->getQueryParam('order')) {
  138 |             $params['order'] = strtoupper($request->getQueryParam('order'));
  139 |         } else if ($request->getQueryParam('asc')) {
  140 |             // legacy
  141 |             $params['order'] = $request->getQueryParam('asc') === 'true' ?
  142 |                 SearchParams::ORDER_ASC : SearchParams::ORDER_DESC;
  143 |         }
  144 | 
  145 |         $q = $request->getQueryParam('q');
  146 | 
  147 |         if ($q && is_string($q)) {
  148 |             $params['q'] = trim($q);
  149 |         }
  150 | 
  151 |         if ($request->getQueryParam('textFilter')) {
  152 |             $params['textFilter'] = $request->getQueryParam('textFilter');
  153 |         }
  154 | 
  155 |         if ($request->getQueryParam('primaryFilter')) {
  156 |             $params['primaryFilter'] = $request->getQueryParam('primaryFilter');
  157 |         }
  158 | 
  159 |         if ($queryParams['boolFilterList'] ?? null) {
  160 |             $params['boolFilterList'] = (array) $queryParams['boolFilterList'];
  161 |         }
  162 | 
  163 |         if ($queryParams['filterList'] ?? null) {
  164 |             $params['filterList'] = (array) $queryParams['filterList'];
  165 |         }
  166 | 
  167 |         $select = $request->getQueryParam('attributeSelect') ?? $request->getQueryParam('select');
  168 | 
  169 |         if ($select) {
  170 |             $params['select'] = explode(',', $select);
  171 |         }
  172 | 
  173 |         return $params;
  174 |     }
  175 | 
  176 |     /**
  177 |      * @param array<string, mixed> $params
  178 |      * @throws BadRequest
  179 |      * @throws Forbidden
  180 |      */
  181 |     private function handleRawParams(array &$params, Request $request): void
  182 |     {
  183 |         if (isset($params['maxSize']) && !is_int($params['maxSize'])) {
  184 |             throw new BadRequest('maxSize must be integer.');
  185 |         }
  186 | 
  187 |         $this->handleQ($params, $request);
  188 |         $this->handleMaxSize($params);
  189 |     }
  190 | 
  191 |     private function hasFullTextSearch(Request $request): bool
  192 |     {
  193 |         $scope = $request->getRouteParam('controller');
  194 | 
  195 |         if (!$scope) {
  196 |             return false;
  197 |         }
  198 | 
  199 |         if ($request->getRouteParam('action') !== 'index') {
  200 |             return false;
  201 |         }
  202 | 
  203 |         return $this->textMetadataProvider->hasFullTextSearch($scope);
  204 |     }
  205 | 
  206 |     /**
  207 |      * @param array<string, mixed> $params
  208 |      * @throws Forbidden
  209 |      */
  210 |     private function handleMaxSize(array &$params): void
  211 |     {
  212 |         $value = $params['maxSize'] ?? null;
  213 | 
  214 |         $limit = $this->config->get('recordListMaxSizeLimit') ?? self::MAX_SIZE_LIMIT;
  215 | 
  216 |         if ($value === null) {
  217 |             $params['maxSize'] = $limit;
  218 |         }
  219 | 
  220 |         if ($value > $limit) {
  221 |             throw new Forbidden("Max size should not exceed $limit. Use offset and limit.");
  222 |         }
  223 |     }
  224 | 
  225 |     /**
  226 |      * @param array<string, mixed> $params
  227 |      * @throws BadRequest
  228 |      */
  229 |     private function handleQ(array &$params, Request $request): void
  230 |     {
  231 |         $q = $params['q'] ?? null;
  232 | 
  233 |         if ($q === null) {
  234 |             return;
  235 |         }
  236 | 
  237 |         if (!is_string($q)) {
  238 |             throw new BadRequest("q must be string.");
  239 |         }
  240 | 
  241 |         if (!$this->config->get('quickSearchFullTextAppendWildcard')) {
  242 |             return;
  243 |         }
  244 | 
  245 |         if (
  246 |             !str_contains($q, '*') &&
  247 |             !str_contains($q, '"') &&
  248 |             !str_contains($q, '+') &&
  249 |             !str_contains($q, '-') &&
  250 |             $this->hasFullTextSearch($request)
  251 |         ) {
  252 |             $params['q'] = $q . '*';
  253 |         }
  254 |     }
  255 | }
===== END FILE: application/Espo/Core/Record/SearchParamsFetcher.php =====

===== FILE: application/Espo/Core/Select/Where/Checker.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select\Where;
   31 | 
   32 | use Espo\Core\Exceptions\Forbidden;
   33 | use Espo\Core\Exceptions\BadRequest;
   34 | use Espo\Core\Acl;
   35 | use Espo\Core\Select\Where\Item\Type;
   36 | use Espo\ORM\Defs\Params\RelationParam;
   37 | use Espo\ORM\QueryComposer\BaseQueryComposer as QueryComposer;
   38 | use Espo\ORM\QueryComposer\Util as QueryUtil;
   39 | use Espo\ORM\EntityManager;
   40 | use Espo\ORM\Entity;
   41 | use Espo\ORM\BaseEntity;
   42 | 
   43 | /**
   44 |  * Checks Where parameters. Throws an exception if anything not allowed is met.
   45 |  */
   46 | class Checker
   47 | {
   48 |     private ?Entity $seed = null;
   49 | 
   50 |     private const TYPE_IN_CATEGORY = 'inCategory';
   51 |     private const TYPE_IS_USER_FROM_TEAMS = 'isUserFromTeams';
   52 | 
   53 |     /** @var string[] */
   54 |     private $nestingTypeList = [
   55 |         Type::OR,
   56 |         Type::AND,
   57 |         Type::NOT,
   58 |         Type::SUBQUERY_IN,
   59 |         Type::SUBQUERY_NOT_IN,
   60 |     ];
   61 | 
   62 |     /** @var string[] */
   63 |     private $subQueryTypeList = [
   64 |         Type::SUBQUERY_IN,
   65 |         Type::SUBQUERY_NOT_IN,
   66 |         Type::NOT,
   67 |     ];
   68 | 
   69 |     /** @var string[] */
   70 |     private $linkTypeList = [
   71 |         self::TYPE_IN_CATEGORY,
   72 |         self::TYPE_IS_USER_FROM_TEAMS,
   73 |         Type::IS_LINKED_WITH_ANY,
   74 |         Type::IS_LINKED_WITH_NONE,
   75 |         Type::IS_LINKED_WITH,
   76 |         Type::IS_NOT_LINKED_WITH,
   77 |         Type::IS_LINKED_WITH_ALL,
   78 |     ];
   79 | 
   80 |     public function __construct(
   81 |         private string $entityType,
   82 |         private EntityManager $entityManager,
   83 |         private Acl $acl
   84 |     ) {}
   85 | 
   86 |     /**
   87 |      * Check.
   88 |      *
   89 |      * @throws Forbidden
   90 |      * @throws BadRequest
   91 |      */
   92 |     public function check(Item $item, Params $params): void
   93 |     {
   94 |         $this->checkItem($item, $params);
   95 |     }
   96 | 
   97 |     /**
   98 |      * @throws BadRequest
   99 |      * @throws Forbidden
  100 |      */
  101 |     private function checkItem(Item $item, Params $params): void
  102 |     {
  103 |         $type = $item->getType();
  104 |         $attribute = $item->getAttribute();
  105 |         $value = $item->getValue();
  106 | 
  107 |         $forbidComplexExpressions = $params->forbidComplexExpressions();
  108 |         $checkWherePermission = $params->applyPermissionCheck();
  109 | 
  110 |         if ($forbidComplexExpressions) {
  111 |             if (in_array($type, $this->subQueryTypeList)) {
  112 |                 throw new Forbidden("Sub-queries are forbidden in where.");
  113 |             }
  114 |         }
  115 | 
  116 |         if ($attribute && $forbidComplexExpressions) {
  117 |             if (QueryUtil::isComplexExpression($attribute)) {
  118 |                 throw new Forbidden("Complex expressions are forbidden in where.");
  119 |             }
  120 |         }
  121 | 
  122 |         if ($attribute) {
  123 |             $argumentList = QueryComposer::getAllAttributesFromComplexExpression($attribute);
  124 | 
  125 |             foreach ($argumentList as $argument) {
  126 |                 $this->checkAttributeExistence($argument, $type);
  127 | 
  128 |                 if ($checkWherePermission) {
  129 |                     $this->checkAttributePermission($argument, $type);
  130 |                 }
  131 |             }
  132 |         }
  133 | 
  134 |         if (in_array($type, $this->nestingTypeList) && is_array($value)) {
  135 |             foreach ($value as $subItem) {
  136 |                 $this->checkItem(Item::fromRaw($subItem), $params);
  137 |             }
  138 |         }
  139 |     }
  140 | 
  141 |     /**
  142 |      * @throws BadRequest
  143 |      */
  144 |     private function checkAttributeExistence(string $attribute, string $type): void
  145 |     {
  146 |         if (str_contains($attribute, '.')) {
  147 |             // @todo Check existence of foreign attributes.
  148 |             return;
  149 |         }
  150 | 
  151 |         if (in_array($type, $this->linkTypeList)) {
  152 |             if (!$this->getSeed()->hasRelation($attribute)) {
  153 |                 throw new BadRequest("Not existing relation '$attribute' in where.");
  154 |             }
  155 | 
  156 |             return;
  157 |         }
  158 | 
  159 |         if (!$this->getSeed()->hasAttribute($attribute)) {
  160 |             throw new BadRequest("Not existing attribute '$attribute' in where.");
  161 |         }
  162 |     }
  163 | 
  164 |     /**
  165 |      * @throws Forbidden
  166 |      */
  167 |     private function checkAttributePermission(string $attribute, string $type): void
  168 |     {
  169 |         $entityType = $this->entityType;
  170 | 
  171 |         if (str_contains($attribute, '.')) {
  172 |             [$link, $attribute] = explode('.', $attribute);
  173 | 
  174 |             if (!$this->getSeed()->hasRelation($link)) {
  175 |                 // TODO allow alias
  176 |                 throw new Forbidden("Bad relation '$link' in where.");
  177 |             }
  178 | 
  179 |             $foreignEntityType = $this->getRelationParam($this->getSeed(), $link, RelationParam::ENTITY);
  180 | 
  181 |             if (!$foreignEntityType) {
  182 |                 throw new Forbidden("Bad relation '$link' in where.");
  183 |             }
  184 | 
  185 |             if (
  186 |                 !$this->acl->checkScope($foreignEntityType) ||
  187 |                 in_array($link, $this->acl->getScopeForbiddenLinkList($entityType))
  188 |             ) {
  189 |                 throw new Forbidden("Forbidden relation '$link' in where.");
  190 |             }
  191 | 
  192 |             if (in_array($attribute, $this->acl->getScopeForbiddenAttributeList($foreignEntityType))) {
  193 |                 throw new Forbidden("Forbidden attribute '$link.{$attribute}' in where.");
  194 |             }
  195 | 
  196 |             return;
  197 |         }
  198 | 
  199 |         if (in_array($type, $this->linkTypeList)) {
  200 |             $link = $attribute;
  201 | 
  202 |             if (!$this->getSeed()->hasRelation($link)) {
  203 |                 throw new Forbidden("Bad relation '$link' in where.");
  204 |             }
  205 | 
  206 |             $foreignEntityType = $this->getRelationParam($this->getSeed(), $link, RelationParam::ENTITY);
  207 | 
  208 |             if (!$foreignEntityType) {
  209 |                 throw new Forbidden("Bad relation '$link' in where.");
  210 |             }
  211 | 
  212 |             if (
  213 |                 in_array($link, $this->acl->getScopeForbiddenFieldList($entityType)) ||
  214 |                 !$this->acl->checkScope($foreignEntityType) ||
  215 |                 in_array($link, $this->acl->getScopeForbiddenLinkList($entityType))
  216 |             ) {
  217 |                 throw new Forbidden("Forbidden relation '$link' in where.");
  218 |             }
  219 | 
  220 |             return;
  221 |         }
  222 | 
  223 |         if (in_array($attribute, $this->acl->getScopeForbiddenAttributeList($entityType))) {
  224 |             throw new Forbidden("Forbidden attribute '$attribute' in where.");
  225 |         }
  226 |     }
  227 | 
  228 |     private function getSeed(): Entity
  229 |     {
  230 |         return $this->seed ?? $this->entityManager->getNewEntity($this->entityType);
  231 |     }
  232 | 
  233 |     private function getRelationParam(Entity $entity, string $relation, string $param): mixed
  234 |     {
  235 |         if ($entity instanceof BaseEntity) {
  236 |             return $entity->getRelationParam($relation, $param);
  237 |         }
  238 | 
  239 |         $entityDefs = $this->entityManager
  240 |             ->getDefs()
  241 |             ->getEntity($entity->getEntityType());
  242 | 
  243 |         if (!$entityDefs->hasRelation($relation)) {
  244 |             return null;
  245 |         }
  246 | 
  247 |         return $entityDefs->getRelation($relation)->getParam($param);
  248 |     }
  249 | }
===== END FILE: application/Espo/Core/Select/Where/Checker.php =====

===== FILE: application/Espo/Core/Select/Where/ItemGeneralConverter.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select\Where;
   31 | 
   32 | use DateTimeZone;
   33 | use Espo\Core\Exceptions\BadRequest;
   34 | use Espo\Core\Field\DateTime;
   35 | use Espo\Core\Select\Where\Item\Data;
   36 | use Espo\Core\Select\Where\Item\Type;
   37 | use Espo\Core\Select\Helpers\RandomStringGenerator;
   38 | use Espo\Core\Utils\Config;
   39 | use Espo\Core\Utils\DateTime as DateTimeUtil;
   40 | use Espo\Core\Utils\Metadata;
   41 | use Espo\Entities\ArrayValue;
   42 | use Espo\Entities\User;
   43 | use Espo\ORM\Defs as ORMDefs;
   44 | use Espo\ORM\Defs\Params\AttributeParam;
   45 | use Espo\ORM\Entity;
   46 | use Espo\ORM\Name\Attribute;
   47 | use Espo\ORM\Query\Part\Condition as Cond;
   48 | use Espo\ORM\Query\Part\Join;
   49 | use Espo\ORM\Query\Part\WhereClause;
   50 | use Espo\ORM\Query\Part\WhereItem as WhereClauseItem;
   51 | use Espo\ORM\Query\Select;
   52 | use Espo\ORM\Query\SelectBuilder as QueryBuilder;
   53 | 
   54 | use Exception;
   55 | use RuntimeException;
   56 | 
   57 | /**
   58 |  * Converts a where item to a where clause (for ORM).
   59 |  */
   60 | class ItemGeneralConverter implements ItemConverter
   61 | {
   62 |     public function __construct(
   63 |         private string $entityType,
   64 |         private User $user,
   65 |         private DateTimeItemTransformer $dateTimeItemTransformer,
   66 |         private Scanner $scanner,
   67 |         private ItemConverterFactory $itemConverterFactory,
   68 |         private RandomStringGenerator $randomStringGenerator,
   69 |         private ORMDefs $ormDefs,
   70 |         private Config $config,
   71 |         private Metadata $metadata,
   72 |         private Config\ApplicationConfig $applicationConfig,
   73 |     ) {}
   74 | 
   75 |     /**
   76 |      * @throws BadRequest
   77 |      */
   78 |     public function convert(QueryBuilder $queryBuilder, Item $item): WhereClauseItem
   79 |     {
   80 |         $type = $item->getType();
   81 |         $value = $item->getValue();
   82 |         $attribute = $item->getAttribute();
   83 |         $data = $item->getData();
   84 | 
   85 |         if ($data instanceof Item\Data\DateTime) {
   86 |             return $this->convert(
   87 |                 $queryBuilder,
   88 |                 $this->dateTimeItemTransformer->transform($item)
   89 |             );
   90 |         }
   91 | 
   92 |         if (!$type) {
   93 |             throw new BadRequest("Bad where item. No 'type'.");
   94 |         }
   95 | 
   96 |         if (
   97 |             $attribute &&
   98 |             $this->itemConverterFactory->has($this->entityType, $attribute, $type)
   99 |         ) {
  100 | 
  101 |             $converter = $this->itemConverterFactory->create(
  102 |                 $this->entityType,
  103 |                 $attribute,
  104 |                 $type,
  105 |                 $this->user
  106 |             );
  107 | 
  108 |             return $converter->convert($queryBuilder, $item);
  109 |         }
  110 | 
  111 |         switch ($type) {
  112 |             case Type::OR:
  113 |             case Type::AND:
  114 |                 return WhereClause::fromRaw($this->groupProcessAndOr($queryBuilder, $type, $value));
  115 | 
  116 |             case Type::NOT:
  117 |             case Type::SUBQUERY_NOT_IN:
  118 |             case Type::SUBQUERY_IN:
  119 |                 return WhereClause::fromRaw($this->groupProcessSubQuery($type, $value));
  120 |         }
  121 | 
  122 |         if (!$attribute) {
  123 |             throw new BadRequest("Bad where item. No 'attribute'.");
  124 |         }
  125 | 
  126 |         switch ($type) {
  127 |             // @todo Revise. Maybe to use regular like, in, etc. types?
  128 |             case 'columnLike':
  129 |             case 'columnIn':
  130 |             case 'columnNotIn':
  131 |             case 'columnIsNotNull':
  132 |             case 'columnEquals':
  133 |             case 'columnNotEquals':
  134 |                 return WhereClause::fromRaw($this->groupProcessColumn($type, $attribute, $value));
  135 | 
  136 |             case Type::ARRAY_ANY_OF:
  137 |             case Type::ARRAY_NONE_OF:
  138 |             case Type::ARRAY_IS_EMPTY:
  139 |             case Type::ARRAY_ALL_OF:
  140 |             case Type::ARRAY_IS_NOT_EMPTY:
  141 |                 return WhereClause::fromRaw($this->groupProcessArray($queryBuilder, $type, $attribute, $value));
  142 |         }
  143 | 
  144 |         if ($type === Type::IN) {
  145 |             return WhereClause::fromRaw($this->processIn($attribute, $value));
  146 |         }
  147 | 
  148 |         if ($type === Type::NOT_IN) {
  149 |             return WhereClause::fromRaw($this->processNotIn($attribute, $value));
  150 |         }
  151 | 
  152 |         if ($type === Type::IS_LINKED_WITH) {
  153 |             return WhereClause::fromRaw($this->processLinkedWith($attribute, $value));
  154 |         }
  155 | 
  156 |         if ($type === Type::IS_NOT_LINKED_WITH) {
  157 |             return WhereClause::fromRaw($this->processNotLinkedWith($attribute, $value));
  158 |         }
  159 | 
  160 |         if ($type === Type::IS_LINKED_WITH_ALL) {
  161 |             return WhereClause::fromRaw($this->processLinkedWithAll($attribute, $value));
  162 |         }
  163 | 
  164 |         if ($type === Type::IS_LINKED_WITH_ANY) {
  165 |             return WhereClause::fromRaw($this->processIsLinked($attribute));
  166 |         }
  167 | 
  168 |         if ($type === Type::IS_LINKED_WITH_NONE) {
  169 |             return WhereClause::fromRaw($this->processIsNotLinked($attribute));
  170 |         }
  171 | 
  172 |         if ($type === Type::EXPRESSION) {
  173 |             return WhereClause::fromRaw($this->processExpression($attribute));
  174 |         }
  175 | 
  176 |         if ($type === Type::EQUALS) {
  177 |             return WhereClause::fromRaw($this->processEquals($attribute, $value));
  178 |         }
  179 | 
  180 |         if ($type === Type::NOT_EQUALS) {
  181 |             return WhereClause::fromRaw($this->processNotEquals($attribute, $value));
  182 |         }
  183 | 
  184 |         if ($type === Type::ON) {
  185 |             return WhereClause::fromRaw($this->processOn($attribute, $value));
  186 |         }
  187 | 
  188 |         if ($type === Type::NOT_ON) {
  189 |             return WhereClause::fromRaw($this->processNotOn($attribute, $value));
  190 |         }
  191 | 
  192 |         if ($type === Type::EVER) {
  193 |             return WhereClause::fromRaw($this->processEver($attribute));
  194 |         }
  195 | 
  196 |         if ($type === Type::TODAY) {
  197 |             return WhereClause::fromRaw($this->processToday($attribute, $item->getData()));
  198 |         }
  199 | 
  200 |         if ($type === Type::PAST) {
  201 |             return WhereClause::fromRaw($this->processPast($attribute, $item->getData()));
  202 |         }
  203 | 
  204 |         if ($type === Type::FUTURE) {
  205 |             return WhereClause::fromRaw($this->processFuture($attribute, $item->getData()));
  206 |         }
  207 | 
  208 |         if ($type === Type::LAST_SEVEN_DAYS) {
  209 |             return WhereClause::fromRaw($this->processLastSevenDays($attribute, $item->getData()));
  210 |         }
  211 | 
  212 |         if ($type === Type::LAST_X_DAYS) {
  213 |             return WhereClause::fromRaw($this->processLastXDays($attribute, $value, $item->getData()));
  214 |         }
  215 | 
  216 |         if ($type === Type::NEXT_X_DAYS) {
  217 |             return WhereClause::fromRaw($this->processNextXDays($attribute, $value, $item->getData()));
  218 |         }
  219 | 
  220 |         if ($type === Type::OLDER_THAN_X_DAYS) {
  221 |             return WhereClause::fromRaw($this->processOlderThanXDays($attribute, $value, $item->getData()));
  222 |         }
  223 | 
  224 |         if ($type === Type::AFTER_X_DAYS) {
  225 |             return WhereClause::fromRaw($this->processAfterXDays($attribute, $value, $item->getData()));
  226 |         }
  227 | 
  228 |         if ($type === Type::CURRENT_MONTH) {
  229 |             return WhereClause::fromRaw($this->processCurrentMonth($attribute));
  230 |         }
  231 | 
  232 |         if ($type === Type::LAST_MONTH) {
  233 |             return WhereClause::fromRaw($this->processLastMonth($attribute));
  234 |         }
  235 | 
  236 |         if ($type === Type::NEXT_MONTH) {
  237 |             return WhereClause::fromRaw($this->processNextMonth($attribute));
  238 |         }
  239 | 
  240 |         if ($type === Type::CURRENT_QUARTER) {
  241 |             return WhereClause::fromRaw($this->processCurrentQuarter($attribute));
  242 |         }
  243 | 
  244 |         if ($type === Type::LAST_QUARTER) {
  245 |             return WhereClause::fromRaw($this->processLastQuarter($attribute));
  246 |         }
  247 | 
  248 |         if ($type === Type::CURRENT_YEAR) {
  249 |             return WhereClause::fromRaw($this->processCurrentYear($attribute));
  250 |         }
  251 | 
  252 |         if ($type === Type::LAST_YEAR) {
  253 |             return WhereClause::fromRaw($this->processLastYear($attribute));
  254 |         }
  255 | 
  256 |         if ($type === Type::CURRENT_FISCAL_YEAR) {
  257 |             return WhereClause::fromRaw($this->processCurrentFiscalYear($attribute));
  258 |         }
  259 | 
  260 |         if ($type === Type::LAST_FISCAL_YEAR) {
  261 |             return WhereClause::fromRaw($this->processLastFiscalYear($attribute));
  262 |         }
  263 | 
  264 |         if ($type === Type::CURRENT_FISCAL_QUARTER) {
  265 |             return WhereClause::fromRaw($this->processCurrentFiscalQuarter($attribute));
  266 |         }
  267 | 
  268 |         if ($type === Type::LAST_FISCAL_QUARTER) {
  269 |             return WhereClause::fromRaw($this->processLastFiscalQuarter($attribute));
  270 |         }
  271 | 
  272 |         if ($type === Type::BEFORE) {
  273 |             return WhereClause::fromRaw($this->processBefore($attribute, $value));
  274 |         }
  275 | 
  276 |         if ($type === Type::AFTER) {
  277 |             return WhereClause::fromRaw($this->processAfter($attribute, $value));
  278 |         }
  279 | 
  280 |         if ($type === Type::BETWEEN) {
  281 |             return WhereClause::fromRaw($this->processBetween($attribute, $value));
  282 |         }
  283 | 
  284 |         if ($type === Type::LIKE) {
  285 |             return WhereClause::fromRaw($this->processLike($attribute, $value));
  286 |         }
  287 | 
  288 |         if ($type === Type::NOT_LIKE) {
  289 |             return WhereClause::fromRaw($this->processNotLike($attribute, $value));
  290 |         }
  291 | 
  292 |         if ($type === Type::IS_NULL) {
  293 |             return WhereClause::fromRaw($this->processIsNull($attribute));
  294 |         }
  295 | 
  296 |         if ($type === Type::NONE) {
  297 |             return WhereClause::fromRaw($this->processNone());
  298 |         }
  299 | 
  300 |         if ($type === Type::ANY) {
  301 |             return WhereClause::fromRaw($this->processAny());
  302 |         }
  303 | 
  304 |         if ($type === Type::IS_NOT_NULL) {
  305 |             return WhereClause::fromRaw($this->processIsNotNull($attribute));
  306 |         }
  307 | 
  308 |         if ($type === Type::IS_TRUE) {
  309 |             return WhereClause::fromRaw($this->processIsTrue($attribute));
  310 |         }
  311 | 
  312 |         if ($type === Type::IS_FALSE) {
  313 |             return WhereClause::fromRaw($this->processIsFalse($attribute));
  314 |         }
  315 | 
  316 |         if ($type === Type::STARTS_WITH) {
  317 |             return WhereClause::fromRaw($this->processStartsWith($attribute, $value));
  318 |         }
  319 | 
  320 |         if ($type === Type::ENDS_WITH) {
  321 |             return WhereClause::fromRaw($this->processEndsWith($attribute, $value));
  322 |         }
  323 | 
  324 |         if ($type === Type::CONTAINS) {
  325 |             return WhereClause::fromRaw($this->processContains($attribute, $value));
  326 |         }
  327 | 
  328 |         if ($type === Type::NOT_CONTAINS) {
  329 |             return WhereClause::fromRaw($this->processNotContains($attribute, $value));
  330 |         }
  331 | 
  332 |         if ($type === Type::GREATER_THAN) {
  333 |             return WhereClause::fromRaw($this->processGreaterThan($attribute, $value));
  334 |         }
  335 | 
  336 |         if ($type === Type::LESS_THAN) {
  337 |             return WhereClause::fromRaw($this->processLessThan($attribute, $value));
  338 |         }
  339 | 
  340 |         if ($type === Type::GREATER_THAN_OR_EQUALS) {
  341 |             return WhereClause::fromRaw($this->processGreaterThanOrEquals($attribute, $value));
  342 |         }
  343 | 
  344 |         if ($type === Type::LESS_THAN_OR_EQUALS) {
  345 |             return WhereClause::fromRaw($this->processLessThanOrEquals($attribute, $value));
  346 |         }
  347 | 
  348 |         if (!$this->itemConverterFactory->hasForType($type)) {
  349 |             throw new BadRequest("Unknown where item type '$type'.");
  350 |         }
  351 | 
  352 |         $converter = $this->itemConverterFactory->createForType($type, $this->entityType, $this->user);
  353 | 
  354 |         return $converter->convert($queryBuilder, $item);
  355 |     }
  356 | 
  357 |     /**
  358 |      * @param mixed $value
  359 |      * @return array<string|int, mixed>
  360 |      * @throws BadRequest
  361 |      */
  362 |     private function groupProcessAndOr(QueryBuilder $queryBuilder, string $type, $value): array
  363 |     {
  364 |         if (!is_array($value)) {
  365 |             throw new BadRequest("Bad where item.");
  366 |         }
  367 | 
  368 |         $whereClause = [];
  369 | 
  370 |         foreach ($value as $item) {
  371 |             $subPart = $this->convert($queryBuilder, Item::fromRaw($item))->getRaw();
  372 | 
  373 |             foreach ($subPart as $left => $right) {
  374 |                 if (!empty($right) || is_null($right) || $right === '' || $right === 0 || $right === false) {
  375 |                     $whereClause[] = [
  376 |                         $left => $right,
  377 |                     ];
  378 |                 }
  379 |             }
  380 |         }
  381 | 
  382 |         return [
  383 |             strtoupper($type) => $whereClause,
  384 |         ];
  385 |     }
  386 | 
  387 |     /**
  388 |      * @param mixed $value
  389 |      * @return array<string|int, mixed>
  390 |      * @throws BadRequest
  391 |      */
  392 |     private function groupProcessSubQuery(string $type, $value): array
  393 |     {
  394 |         if (!is_array($value)) {
  395 |             throw new BadRequest("Bad where item.");
  396 |         }
  397 | 
  398 |         $sqQueryBuilder = QueryBuilder::create()
  399 |             ->from($this->entityType);
  400 | 
  401 |         $whereItem = Item::fromRaw([
  402 |             'type' => Type::AND,
  403 |             'value' => $value,
  404 |         ]);
  405 | 
  406 |         $whereClause = $this->convert($sqQueryBuilder, $whereItem)->getRaw();
  407 | 
  408 |         $this->scanner->apply($sqQueryBuilder, $whereItem);
  409 | 
  410 |         $rawParams = $sqQueryBuilder->build()->getRaw();
  411 | 
  412 |         $key = $type === Type::SUBQUERY_IN ? 'id=s' : 'id!=s';
  413 | 
  414 |         return [
  415 |             $key => Select::fromRaw([
  416 |                 'select' => [Attribute::ID],
  417 |                 'from' => $this->entityType,
  418 |                 'whereClause' => $whereClause,
  419 |                 'leftJoins' => $rawParams['leftJoins'] ?? [],
  420 |                 'joins' => $rawParams['joins'] ?? [],
  421 |             ]),
  422 |         ];
  423 |     }
  424 | 
  425 |     /**
  426 |      * @return array<string|int, mixed>
  427 |      * @throws BadRequest
  428 |      */
  429 |     private function groupProcessColumn(
  430 |         string $type,
  431 |         string $attribute,
  432 |         mixed $value
  433 |     ): array {
  434 | 
  435 |         $link = $this->metadata->get(['entityDefs', $this->entityType, 'fields', $attribute, 'link']);
  436 |         $column = $this->metadata->get(['entityDefs', $this->entityType, 'fields', $attribute, 'column']);
  437 | 
  438 |         if (!$column || !$link) {
  439 |             throw new BadRequest("Bad where item 'column'.");
  440 |         }
  441 | 
  442 |         $subQueryBuilder = QueryBuilder::create()
  443 |             ->from($this->entityType)
  444 |             ->select(Attribute::ID)
  445 |             ->leftJoin($link);
  446 | 
  447 |         $alias = $link;
  448 |         $expr = "{$alias}Middle.$column";
  449 | 
  450 |         if ($type === 'columnLike') {
  451 |             $where = [$expr . '*' => $value];
  452 |         } else if ($type === 'columnIn') {
  453 |             $where = [$expr . '=' => $value];
  454 |         } else if ($type === 'columnEquals') {
  455 |             $where = [$expr . '=' => $value];
  456 |         } else if ($type === 'columnNotEquals') {
  457 |             $where = [$expr . '!=' => $value];
  458 |         } else if ($type === 'columnNotIn') {
  459 |             $where = [$expr . '!=' => $value];
  460 |         } else if ($type === 'columnIsNull') {
  461 |             $where = [$expr . '=' => null];
  462 |         } else if ($type === 'columnIsNotNull') {
  463 |             $where = [$expr . '!=' => null];
  464 |         } else {
  465 |             throw new BadRequest("Bad where item 'column'.");
  466 |         }
  467 | 
  468 |         return Cond::in(
  469 |             Cond::column(Attribute::ID),
  470 |             $subQueryBuilder
  471 |                 ->where($where)
  472 |                 ->build()
  473 |         )->getRaw();
  474 |     }
  475 | 
  476 |     /**
  477 |      * @param mixed $value
  478 |      * @return array<string|int, mixed>
  479 |      * @throws BadRequest
  480 |      */
  481 |     private function groupProcessArray(
  482 |         QueryBuilder $queryBuilder,
  483 |         string $type,
  484 |         string $attribute,
  485 |         $value
  486 |     ): array {
  487 | 
  488 |         $arrayAttribute = $attribute;
  489 |         $arrayEntityType = $this->entityType;
  490 |         $idPart = Attribute::ID;
  491 | 
  492 |         $isForeign = str_contains($attribute, '.');
  493 | 
  494 |         $isForeignType = false;
  495 | 
  496 |         $entityDefs = $this->ormDefs->getEntity($this->entityType);
  497 | 
  498 |         if (!$isForeign) {
  499 |             $isForeignType = $entityDefs->getAttribute($attribute)->getType() === Entity::FOREIGN;
  500 |             $isForeign = $isForeignType;
  501 |         }
  502 | 
  503 |         if ($isForeign) {
  504 |             if ($isForeignType) {
  505 |                 $arrayLink = $entityDefs->getAttribute($attribute)->getParam(AttributeParam::RELATION);
  506 |                 $arrayAttribute = $entityDefs->getAttribute($attribute)->getParam(AttributeParam::FOREIGN);
  507 |             } else {
  508 |                 [$arrayLink, $arrayAttribute] = explode('.', $attribute);
  509 |             }
  510 | 
  511 |             if (!$arrayLink || !$arrayAttribute) {
  512 |                 throw new BadRequest("Bad where item.");
  513 |             }
  514 | 
  515 |             $arrayEntityType = $entityDefs->getRelation($arrayLink)->getForeignEntityType();
  516 |             $arrayAlias = "{$arrayLink}ArrayFilter{$this->randomStringGenerator->generate()}";
  517 |             $idPart = "$arrayAlias.id";
  518 | 
  519 |             $queryBuilder->leftJoin($arrayLink, $arrayAlias);
  520 | 
  521 |             // A sub-query is supposed to be used.
  522 |             /*
  523 |             $relationType = $entityDefs->getRelation($arrayLink)->getType();
  524 | 
  525 |             if (
  526 |                 in_array($relationType, [
  527 |                     Entity::MANY_MANY,
  528 |                     Entity::HAS_MANY,
  529 |                     Entity::HAS_CHILDREN,
  530 |                 ])
  531 |             ) {
  532 |                 $queryBuilder->distinct();
  533 |             }
  534 |             */
  535 |         }
  536 | 
  537 |         if ($type === Type::ARRAY_ANY_OF) {
  538 |             if (!$value && !is_array($value)) {
  539 |                 throw new BadRequest("Bad where item. No value.");
  540 |             }
  541 | 
  542 |             $subQuery = QueryBuilder::create()
  543 |                 ->select('entityId')
  544 |                 ->from(ArrayValue::ENTITY_TYPE)
  545 |                 ->where([
  546 |                     'entityType' => $arrayEntityType,
  547 |                     'attribute' => $arrayAttribute,
  548 |                     'value' => $value,
  549 |                 ])
  550 |                 ->build();
  551 | 
  552 |             return [$idPart . '=s' => $subQuery->getRaw()];
  553 |         }
  554 | 
  555 |         if ($type === Type::ARRAY_NONE_OF) {
  556 |             if (!$value && !is_array($value)) {
  557 |                 throw new BadRequest("Bad where item 'array'. No value.");
  558 |             }
  559 | 
  560 |             return Cond::not(
  561 |                 Cond::exists(
  562 |                     QueryBuilder::create()
  563 |                         ->select('entityId')
  564 |                         ->from(ArrayValue::ENTITY_TYPE)
  565 |                         ->where([
  566 |                             'entityType' => $arrayEntityType,
  567 |                             'attribute' => $arrayAttribute,
  568 |                             'value' => $value,
  569 |                             'entityId:' => lcfirst($arrayEntityType) . '.id'
  570 |                         ])
  571 |                         ->build()
  572 |                 )
  573 |             )->getRaw();
  574 |         }
  575 | 
  576 |         if ($type === Type::ARRAY_IS_EMPTY) {
  577 |             return Cond::not(
  578 |                 Cond::exists(
  579 |                     QueryBuilder::create()
  580 |                         ->select('entityId')
  581 |                         ->from(ArrayValue::ENTITY_TYPE)
  582 |                         ->where([
  583 |                             'entityType' => $arrayEntityType,
  584 |                             'attribute' => $arrayAttribute,
  585 |                             'entityId:' => lcfirst($arrayEntityType) . '.id'
  586 |                         ])
  587 |                         ->build()
  588 |                 )
  589 |             )->getRaw();
  590 |         }
  591 | 
  592 |         if ($type === Type::ARRAY_IS_NOT_EMPTY) {
  593 |             $subQuery = QueryBuilder::create()
  594 |                 ->select('entityId')
  595 |                 ->from(ArrayValue::ENTITY_TYPE)
  596 |                 ->where([
  597 |                     'entityType' => $arrayEntityType,
  598 |                     'attribute' => $arrayAttribute,
  599 |                 ])
  600 |                 ->build();
  601 | 
  602 |             return [$idPart . '=s' => $subQuery];
  603 |         }
  604 | 
  605 |         if ($type === Type::ARRAY_ALL_OF) {
  606 |             if (!$value && !is_array($value)) {
  607 |                 throw new BadRequest("Bad where item 'array'. No value.");
  608 |             }
  609 | 
  610 |             if (!is_array($value)) {
  611 |                 $value = [$value];
  612 |             }
  613 | 
  614 |             $whereList = [];
  615 | 
  616 |             foreach ($value as $arrayValue) {
  617 |                 $whereList[] = [
  618 |                     $idPart .'=s' => QueryBuilder::create()
  619 |                         ->from(ArrayValue::ENTITY_TYPE)
  620 |                         ->select('entityId')
  621 |                         ->where([
  622 |                             'value' => $arrayValue,
  623 |                             'attribute' => $arrayAttribute,
  624 |                             'entityType' => $arrayEntityType,
  625 |                             'deleted' => false,
  626 |                         ])
  627 |                         ->build()
  628 |                 ];
  629 |             }
  630 | 
  631 |             return $whereList;
  632 |         }
  633 | 
  634 |         throw new BadRequest("Bad where item 'array'.");
  635 |     }
  636 | 
  637 |     /**
  638 |      * A complex expression w/o a value.
  639 |      *
  640 |      * @return array<string|int, mixed>
  641 |      */
  642 |     private function processExpression(string $attribute): array
  643 |     {
  644 |         $key = $attribute;
  645 | 
  646 |         if (!str_ends_with($key, ':')) {
  647 |             $key .= ':';
  648 |         }
  649 | 
  650 |         return [
  651 |             $key => null,
  652 |         ];
  653 |     }
  654 | 
  655 |     /**
  656 |      * @param mixed $value
  657 |      * @return array<string|int, mixed>
  658 |      */
  659 |     private function processLike(string $attribute, $value): array
  660 |     {
  661 |         return [
  662 |             $attribute . '*' => $value,
  663 |         ];
  664 |     }
  665 | 
  666 |     /**
  667 |      * @param mixed $value
  668 |      * @return array<string|int, mixed>
  669 |      */
  670 |     private function processNotLike(string $attribute, $value): array
  671 |     {
  672 |         return [
  673 |             $attribute . '!*' => $value,
  674 |         ];
  675 |     }
  676 | 
  677 |     /**
  678 |      * @param mixed $value
  679 |      * @return array<string|int, mixed>
  680 |      */
  681 |     private function processEquals(string $attribute, $value): array
  682 |     {
  683 |         return [
  684 |             $attribute . '=' => $value,
  685 |         ];
  686 |     }
  687 | 
  688 |     /**
  689 |      * @param mixed $value
  690 |      * @return array<string|int, mixed>
  691 |      */
  692 |     private function processOn(string $attribute, $value): array
  693 |     {
  694 |         return $this->processEquals($attribute, $value);
  695 |     }
  696 | 
  697 |     /**
  698 |      * @param mixed $value
  699 |      * @return array<string|int, mixed>
  700 |      */
  701 |     private function processNotEquals(string $attribute, $value): array
  702 |     {
  703 |         return [
  704 |             $attribute . '!=' => $value,
  705 |         ];
  706 |     }
  707 | 
  708 |     /**
  709 |      * @param mixed $value
  710 |      * @return array<string|int, mixed>
  711 |      */
  712 |     private function processNotOn(string $attribute, $value): array
  713 |     {
  714 |         return $this->processNotEquals($attribute, $value);
  715 |     }
  716 | 
  717 |     /**
  718 |      * @param mixed $value
  719 |      * @return array<string|int, mixed>
  720 |      */
  721 |     private function processStartsWith(string $attribute, $value): array
  722 |     {
  723 |         return [
  724 |             $attribute . '*' => $value . '%',
  725 |         ];
  726 |     }
  727 | 
  728 |     /**
  729 |      * @param mixed $value
  730 |      * @return array<string|int, mixed>
  731 |      */
  732 |     private function processEndsWith(string $attribute, $value): array
  733 |     {
  734 |         return [
  735 |             $attribute . '*' => '%' . $value,
  736 |         ];
  737 |     }
  738 | 
  739 |     /**
  740 |      * @param mixed $value
  741 |      * @return array<string|int, mixed>
  742 |      */
  743 |     private function processContains(string $attribute, $value): array
  744 |     {
  745 |         return [
  746 |             $attribute . '*' => '%' . $value . '%',
  747 |         ];
  748 |     }
  749 | 
  750 |     /**
  751 |      * @param mixed $value
  752 |      * @return array<string|int, mixed>
  753 |      */
  754 |     private function processNotContains(string $attribute, $value): array
  755 |     {
  756 |         return [
  757 |             $attribute . '!*' => '%' . $value . '%',
  758 |         ];
  759 |     }
  760 | 
  761 |     /**
  762 |      * @param mixed $value
  763 |      * @return array<string|int, mixed>
  764 |      */
  765 |     private function processGreaterThan(string $attribute, $value): array
  766 |     {
  767 |         return [
  768 |             $attribute . '>' => $value,
  769 |         ];
  770 |     }
  771 | 
  772 |     /**
  773 |      * @param mixed $value
  774 |      * @return array<string|int, mixed>
  775 |      */
  776 |     private function processAfter(string $attribute, $value): array
  777 |     {
  778 |         return $this->processGreaterThan($attribute, $value);
  779 |     }
  780 | 
  781 |     /**
  782 |      * @param mixed $value
  783 |      * @return array<string|int, mixed>
  784 |      */
  785 |     private function processLessThan(string $attribute, $value): array
  786 |     {
  787 |         return [
  788 |             $attribute . '<' => $value,
  789 |         ];
  790 |     }
  791 | 
  792 |     /**
  793 |      * @param mixed $value
  794 |      * @return array<string|int, mixed>
  795 |      */
  796 |     private function processBefore(string $attribute, $value): array
  797 |     {
  798 |         return $this->processLessThan($attribute, $value);
  799 |     }
  800 | 
  801 |     /**
  802 |      * @param mixed $value
  803 |      * @return array<string|int, mixed>
  804 |      */
  805 |     private function processGreaterThanOrEquals(string $attribute, $value): array
  806 |     {
  807 |         return [
  808 |             $attribute . '>=' => $value,
  809 |         ];
  810 |     }
  811 | 
  812 |     /**
  813 |      * @param mixed $value
  814 |      * @return array<string|int, mixed>
  815 |      */
  816 |     private function processLessThanOrEquals(string $attribute, $value): array
  817 |     {
  818 |         return [
  819 |             $attribute . '<=' => $value,
  820 |         ];
  821 |     }
  822 | 
  823 |     /**
  824 |      * @param mixed $value
  825 |      * @return array<string|int, mixed>
  826 |      * @throws BadRequest
  827 |      */
  828 |     private function processIn(string $attribute, $value): array
  829 |     {
  830 |         if (!is_array($value)) {
  831 |             throw new BadRequest("Bad where item 'in'.");
  832 |         }
  833 | 
  834 |         return [
  835 |             $attribute . '=' => $value,
  836 |         ];
  837 |     }
  838 | 
  839 |     /**
  840 |      * @param mixed $value
  841 |      * @return array<string|int, mixed>
  842 |      * @throws BadRequest
  843 |      */
  844 |     private function processNotIn(string $attribute, $value): array
  845 |     {
  846 |         if (!is_array($value)) {
  847 |             throw new BadRequest("Bad where item 'notIn'.");
  848 |         }
  849 | 
  850 |         return [
  851 |             $attribute . '!=' => $value,
  852 |         ];
  853 |     }
  854 | 
  855 |     /**
  856 |      * @param mixed $value
  857 |      * @return array<string|int, mixed>
  858 |      * @throws BadRequest
  859 |      */
  860 |     private function processBetween(string $attribute, $value): array
  861 |     {
  862 |         if (!is_array($value) || count($value) < 2) {
  863 |             throw new BadRequest("Bad where item 'between'.");
  864 |         }
  865 | 
  866 |         return [
  867 |             'AND' => [
  868 |                 $attribute . '>=' => $value[0],
  869 |                 $attribute . '<=' => $value[1],
  870 |             ]
  871 |         ];
  872 |     }
  873 | 
  874 |     /**
  875 |      * @return array<string, mixed>
  876 |      */
  877 |     private function processAny(): array
  878 |     {
  879 |         return [
  880 |             'true:' => null,
  881 |         ];
  882 |     }
  883 | 
  884 |     /**
  885 |      * @return array<string, mixed>
  886 |      */
  887 |     private function processNone(): array
  888 |     {
  889 |         return [
  890 |             'false:' => null,
  891 |         ];
  892 |     }
  893 | 
  894 |     /**
  895 |      * @return array<string|int, mixed>
  896 |      */
  897 |     private function processIsNull(string $attribute): array
  898 |     {
  899 |         return [
  900 |             $attribute . '=' => null,
  901 |         ];
  902 |     }
  903 | 
  904 |     /**
  905 |      * @return array<string|int, mixed>
  906 |      */
  907 |     private function processIsNotNull(string $attribute): array
  908 |     {
  909 |         return [
  910 |             $attribute . '!=' => null,
  911 |         ];
  912 |     }
  913 | 
  914 |     /**
  915 |      * @return array<string|int, mixed>
  916 |      */
  917 |     private function processEver(string $attribute): array
  918 |     {
  919 |         return $this->processIsNotNull($attribute);
  920 |     }
  921 | 
  922 |     /**
  923 |      * @return array<string|int, mixed>
  924 |      */
  925 |     private function processIsTrue(string $attribute): array
  926 |     {
  927 |         return [
  928 |             $attribute . '=' => true,
  929 |         ];
  930 |     }
  931 | 
  932 |     /**
  933 |      * @return array<string|int, mixed>
  934 |      */
  935 |     private function processIsFalse(string $attribute): array
  936 |     {
  937 |         return [
  938 |             $attribute . '=' => false,
  939 |         ];
  940 |     }
  941 | 
  942 |     /**
  943 |      * @return array<string|int, mixed>
  944 |      * @throws BadRequest
  945 |      */
  946 |     private function processToday(string $attribute, ?Data $data): array
  947 |     {
  948 |         $timeZone = $this->getTimeZone($data);
  949 |         $today = DateTime::createNow()->withTimezone($timeZone);
  950 | 
  951 |         return [
  952 |             $attribute . '=' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
  953 |         ];
  954 |     }
  955 | 
  956 |     /**
  957 |      * @return array<string|int, mixed>
  958 |      * @throws BadRequest
  959 |      */
  960 |     private function processPast(string $attribute, ?Data $data): array
  961 |     {
  962 |         $timeZone = $this->getTimeZone($data);
  963 |         $today = DateTime::createNow()->withTimezone($timeZone);
  964 | 
  965 |         return [
  966 |             $attribute . '<' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
  967 |         ];
  968 |     }
  969 | 
  970 |     /**
  971 |      * @return array<string|int, mixed>
  972 |      * @throws BadRequest
  973 |      */
  974 |     private function processFuture(string $attribute, ?Data $data): array
  975 |     {
  976 |         $timeZone = $this->getTimeZone($data);
  977 |         $today = DateTime::createNow()->withTimezone($timeZone);
  978 | 
  979 |         return [
  980 |             $attribute . '>' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
  981 |         ];
  982 |     }
  983 | 
  984 |     /**
  985 |      * @return array<string|int, mixed>
  986 |      * @throws BadRequest
  987 |      */
  988 |     private function processLastSevenDays(string $attribute, ?Data $data): array
  989 |     {
  990 |         $timeZone = $this->getTimeZone($data);
  991 |         $today = DateTime::createNow()->withTimezone($timeZone);
  992 | 
  993 |         $from = $today->addDays(-7);
  994 | 
  995 |         return [
  996 |             'AND' => [
  997 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
  998 |                 $attribute . '<=' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
  999 |             ]
 1000 |         ];
 1001 |     }
 1002 | 
 1003 |     /**
 1004 |      * @return array<string|int, mixed>
 1005 |      * @throws BadRequest
 1006 |      */
 1007 |     private function processLastXDays(string $attribute, mixed $value, ?Data $data): array
 1008 |     {
 1009 |         $timeZone = $this->getTimeZone($data);
 1010 |         $today = DateTime::createNow()->withTimezone($timeZone);
 1011 | 
 1012 |         $number = intval($value);
 1013 | 
 1014 |         $from = $today->addDays(- $number);
 1015 | 
 1016 |         return [
 1017 |             'AND' => [
 1018 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1019 |                 $attribute . '<=' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1020 |             ]
 1021 |         ];
 1022 |     }
 1023 | 
 1024 |     /**
 1025 |      * @return array<string|int, mixed>
 1026 |      * @throws BadRequest
 1027 |      */
 1028 |     private function processNextXDays(string $attribute, mixed $value, ?Data $data): array
 1029 |     {
 1030 |         $timeZone = $this->getTimeZone($data);
 1031 |         $today = DateTime::createNow()->withTimezone($timeZone);
 1032 | 
 1033 |         $number = intval($value);
 1034 | 
 1035 |         $to = $today->addDays($number);
 1036 | 
 1037 |         return [
 1038 |             'AND' => [
 1039 |                 $attribute . '>=' => $today->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1040 |                 $attribute . '<=' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1041 |             ]
 1042 |         ];
 1043 |     }
 1044 | 
 1045 |     /**
 1046 |      * @return array<string|int, mixed>
 1047 |      * @throws BadRequest
 1048 |      */
 1049 |     private function processOlderThanXDays(string $attribute, mixed $value, ?Data $data): array
 1050 |     {
 1051 |         $timeZone = $this->getTimeZone($data);
 1052 |         $today = DateTime::createNow()->withTimezone($timeZone);
 1053 | 
 1054 |         $number = intval($value);
 1055 | 
 1056 |         $date = $today->addDays(- $number);
 1057 | 
 1058 |         return [
 1059 |             $attribute . '<' =>  $date->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1060 |         ];
 1061 |     }
 1062 | 
 1063 |     /**
 1064 |      * @return array<string|int, mixed>
 1065 |      * @throws BadRequest
 1066 |      */
 1067 |     private function processAfterXDays(string $attribute, mixed $value, ?Data $data): array
 1068 |     {
 1069 |         $timeZone = $this->getTimeZone($data);
 1070 |         $today = DateTime::createNow()->withTimezone($timeZone);
 1071 | 
 1072 |         $number = intval($value);
 1073 | 
 1074 |         $date = $today->addDays($number);
 1075 | 
 1076 |         return [
 1077 |             $attribute . '>' => $date->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1078 |         ];
 1079 |     }
 1080 | 
 1081 |     /**
 1082 |      * @return array<string|int, mixed>
 1083 |      */
 1084 |     private function processCurrentMonth(string $attribute): array
 1085 |     {
 1086 |         $from = DateTime::createNow()
 1087 |             ->withTimezone($this->getSystemTimeZone())
 1088 |             ->modify('first day of this month');
 1089 | 
 1090 |         $to = $from->addMonths(1);
 1091 | 
 1092 |         return [
 1093 |             'AND' => [
 1094 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1095 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1096 |             ]
 1097 |         ];
 1098 |     }
 1099 | 
 1100 |     /**
 1101 |      * @return array<string|int, mixed>
 1102 |      */
 1103 |     private function processLastMonth( string $attribute): array
 1104 |     {
 1105 |         $from = DateTime::createNow()
 1106 |             ->withTimezone($this->getSystemTimeZone())
 1107 |             ->modify('first day of last month');
 1108 | 
 1109 |         $to = $from->addMonths(1);
 1110 | 
 1111 |         return [
 1112 |             'AND' => [
 1113 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1114 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1115 |             ]
 1116 |         ];
 1117 |     }
 1118 | 
 1119 |     /**
 1120 |      * @return array<string|int, mixed>
 1121 |      */
 1122 |     private function processNextMonth(string $attribute): array
 1123 |     {
 1124 |         $from = DateTime::createNow()
 1125 |             ->withTimezone($this->getSystemTimeZone())
 1126 |             ->modify('first day of next month');
 1127 | 
 1128 |         $to = $from->addMonths(1);
 1129 | 
 1130 |         return [
 1131 |             'AND' => [
 1132 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1133 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1134 |             ]
 1135 |         ];
 1136 |     }
 1137 | 
 1138 |     /**
 1139 |      * @return array<string|int, mixed>
 1140 |      */
 1141 |     private function processCurrentQuarter(string $attribute): array
 1142 |     {
 1143 |         $now = DateTime::createNow()
 1144 |             ->withTimezone($this->getSystemTimeZone());
 1145 | 
 1146 |         $quarter = intval(ceil($now->getMonth() / 3));
 1147 | 
 1148 |         $from = $now
 1149 |             ->modify('first day of January this year')
 1150 |             ->addMonths(($quarter - 1) * 3);
 1151 | 
 1152 |         $to = $from->addMonths(3);
 1153 | 
 1154 |         return [
 1155 |             'AND' => [
 1156 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1157 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1158 |             ]
 1159 |         ];
 1160 |     }
 1161 | 
 1162 |     /**
 1163 |      * @return array<string|int, mixed>
 1164 |      */
 1165 |     private function processLastQuarter(string $attribute): array
 1166 |     {
 1167 |         $now = DateTime::createNow()
 1168 |             ->withTimezone($this->getSystemTimeZone());
 1169 | 
 1170 |         $quarter = intval(ceil($now->getMonth() / 3));
 1171 | 
 1172 |         $from = $now->modify('first day of January this year');
 1173 | 
 1174 |         $quarter--;
 1175 | 
 1176 |         if ($quarter == 0) {
 1177 |             $quarter = 4;
 1178 | 
 1179 |             $from = $from->addYears(-1);
 1180 |         }
 1181 | 
 1182 |         $from = $from->addMonths(($quarter - 1) * 3);
 1183 |         $to = $from->addMonths(3);
 1184 | 
 1185 |         return [
 1186 |             'AND' => [
 1187 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1188 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1189 |             ]
 1190 |         ];
 1191 |     }
 1192 | 
 1193 |     /**
 1194 |      * @return array<string|int, mixed>
 1195 |      */
 1196 |     private function processCurrentYear(string $attribute): array
 1197 |     {
 1198 |         $from = DateTime::createNow()
 1199 |             ->withTimezone($this->getSystemTimeZone())
 1200 |             ->modify('first day of January this year');
 1201 | 
 1202 |         $to = $from->addYears(1);
 1203 | 
 1204 |         return [
 1205 |             'AND' => [
 1206 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1207 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1208 |             ]
 1209 |         ];
 1210 |     }
 1211 | 
 1212 |     /**
 1213 |      * @return array<string|int, mixed>
 1214 |      */
 1215 |     private function processLastYear(string $attribute): array
 1216 |     {
 1217 |         $from = DateTime::createNow()
 1218 |             ->withTimezone($this->getSystemTimeZone())
 1219 |             ->modify('first day of January last year');
 1220 | 
 1221 |         $to = $from->addYears(1);
 1222 | 
 1223 |         return [
 1224 |             'AND' => [
 1225 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1226 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1227 |             ]
 1228 |         ];
 1229 |     }
 1230 | 
 1231 |     /**
 1232 |      * @return array<string|int, mixed>
 1233 |      */
 1234 |     private function processCurrentFiscalYear(string $attribute): array
 1235 |     {
 1236 |         $fiscalYearShift = $this->config->get('fiscalYearShift', 0);
 1237 | 
 1238 |         $now = DateTime::createNow()
 1239 |             ->withTimezone($this->getSystemTimeZone());
 1240 | 
 1241 |         $from = $now
 1242 |             ->modify('first day of January this year')
 1243 |             ->addMonths($fiscalYearShift);
 1244 | 
 1245 |         if ($now->getMonth() < $fiscalYearShift + 1) {
 1246 |             $from = $from->addYears(-1);
 1247 |         }
 1248 | 
 1249 |         $to = $from->addYears(1);
 1250 | 
 1251 |         return [
 1252 |             'AND' => [
 1253 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1254 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1255 |             ]
 1256 |         ];
 1257 |     }
 1258 | 
 1259 |     /**
 1260 |      * @return array<string|int, mixed>
 1261 |      */
 1262 |     private function processLastFiscalYear(string $attribute): array
 1263 |     {
 1264 |         $fiscalYearShift = $this->config->get('fiscalYearShift', 0);
 1265 | 
 1266 |         $now = DateTime::createNow()
 1267 |             ->withTimezone($this->getSystemTimeZone());
 1268 | 
 1269 |         $from = $now
 1270 |             ->modify('first day of January this year')
 1271 |             ->addMonths($fiscalYearShift)
 1272 |             ->addYears(-1);
 1273 | 
 1274 |         if ($now->getMonth() < $fiscalYearShift + 1) {
 1275 |             $from = $from->addYears(-1);
 1276 |         }
 1277 | 
 1278 |         $to = $from->addYears(1);
 1279 | 
 1280 |         return [
 1281 |             'AND' => [
 1282 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1283 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1284 |             ]
 1285 |         ];
 1286 |     }
 1287 | 
 1288 |     /**
 1289 |      * @return array<string|int, mixed>
 1290 |      */
 1291 |     private function processCurrentFiscalQuarter(string $attribute): array
 1292 |     {
 1293 |         $fiscalYearShift = $this->config->get('fiscalYearShift', 0);
 1294 | 
 1295 |         $now = DateTime::createNow()
 1296 |             ->withTimezone($this->getSystemTimeZone());
 1297 | 
 1298 |         $quarterShift = (int) floor(($now->getMonth() - $fiscalYearShift - 1) / 3);
 1299 | 
 1300 |         $from = $now
 1301 |             ->modify('first day of January this year')
 1302 |             ->addMonths($fiscalYearShift)
 1303 |             ->addMonths($quarterShift * 3);
 1304 | 
 1305 |         $to = $from->addMonths(3);
 1306 | 
 1307 |         return [
 1308 |             'AND' => [
 1309 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1310 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1311 |             ]
 1312 |         ];
 1313 |     }
 1314 | 
 1315 |     /**
 1316 |      * @return array<string|int, mixed>
 1317 |      */
 1318 |     private function processLastFiscalQuarter(string $attribute): array
 1319 |     {
 1320 |         $fiscalYearShift = $this->config->get('fiscalYearShift', 0);
 1321 | 
 1322 |         $now = DateTime::createNow()
 1323 |             ->withTimezone($this->getSystemTimeZone());
 1324 | 
 1325 |         $quarterShift = (int) floor(($now->getMonth() - $fiscalYearShift - 1) / 3);
 1326 | 
 1327 |         $from = $now
 1328 |             ->modify('first day of January this year')
 1329 |             ->addMonths($fiscalYearShift)
 1330 |             ->addMonths($quarterShift * 3);
 1331 | 
 1332 |         $from = $from->addMonths(-3);
 1333 |         $to = $from->addMonths(3);
 1334 | 
 1335 |         return [
 1336 |             'AND' => [
 1337 |                 $attribute . '>=' => $from->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1338 |                 $attribute . '<' => $to->toDateTime()->format(DateTimeUtil::SYSTEM_DATE_FORMAT),
 1339 |             ]
 1340 |         ];
 1341 |     }
 1342 | 
 1343 |     /**
 1344 |      * @return array<string|int, mixed>
 1345 |      */
 1346 |     private function processIsNotLinked(string $attribute): array
 1347 |     {
 1348 |         $link = $attribute;
 1349 |         $alias = $link . 'IsLinkedFilter' . $this->randomStringGenerator->generate();
 1350 | 
 1351 |         $defs = $this->ormDefs->getEntity($this->entityType)->getRelation($link);
 1352 | 
 1353 |         $relationType = $defs->getType();
 1354 | 
 1355 |         if ($relationType == Entity::MANY_MANY) {
 1356 |             $key = $defs->getForeignMidKey();
 1357 |             $nearKey = $defs->getMidKey();
 1358 |             $middleEntityType = ucfirst($defs->getRelationshipName());
 1359 | 
 1360 |             // The foreign table is not joined as it would perform much slower.
 1361 |             // Trade off is that if a foreign record is deleted but the middle table
 1362 |             // is not yet deleted, it will give a non-actual result.
 1363 |             $subQuery = QueryBuilder::create()
 1364 |                 ->select(Attribute::ID)
 1365 |                 ->from($this->entityType)
 1366 |                 ->leftJoin($middleEntityType, $alias, [
 1367 |                     "$alias.$nearKey:" => Attribute::ID,
 1368 |                     "$alias.deleted" => false,
 1369 |                 ])
 1370 |                 ->where(["$alias.$key" => null])
 1371 |                 ->build();
 1372 | 
 1373 |             return ['id=s' =>  $subQuery];
 1374 |         }
 1375 | 
 1376 |         if (
 1377 |             $relationType == Entity::HAS_MANY ||
 1378 |             $relationType == Entity::HAS_ONE ||
 1379 |             $relationType == Entity::BELONGS_TO ||
 1380 |             $relationType === Entity::HAS_CHILDREN
 1381 |         ) {
 1382 |             $subQuery = QueryBuilder::create()
 1383 |                 ->select(Attribute::ID)
 1384 |                 ->from($this->entityType)
 1385 |                 ->leftJoin($link, $alias)
 1386 |                 ->where([$alias . '.id' => null])
 1387 |                 ->build();
 1388 | 
 1389 |             return ['id=s' =>  $subQuery];
 1390 |         }
 1391 | 
 1392 |         throw new RuntimeException("Bad where item. Not supported relation type.");
 1393 |     }
 1394 | 
 1395 |     /**
 1396 |      * @return array<string|int, mixed>
 1397 |      */
 1398 |     private function processIsLinked(string $attribute): array
 1399 |     {
 1400 |         $link = $attribute;
 1401 |         $alias = $link . 'IsLinkedFilter' . $this->randomStringGenerator->generate();
 1402 | 
 1403 |         $defs = $this->ormDefs->getEntity($this->entityType)->getRelation($link);
 1404 | 
 1405 |         $relationType = $defs->getType();
 1406 | 
 1407 |         if ($relationType == Entity::MANY_MANY) {
 1408 |             $key = $defs->getForeignMidKey();
 1409 |             $nearKey = $defs->getMidKey();
 1410 |             $middleEntityType = ucfirst($defs->getRelationshipName());
 1411 | 
 1412 |             // The foreign table is not joined as it would perform much slower.
 1413 |             // Trade off is that if a foreign record is deleted but the middle table
 1414 |             // is not yet deleted, it will give a non-actual result.
 1415 |             $subQuery = QueryBuilder::create()
 1416 |                 ->select(Attribute::ID)
 1417 |                 ->from($this->entityType)
 1418 |                 ->leftJoin($middleEntityType, $alias, [
 1419 |                     "$alias.$nearKey:" => Attribute::ID,
 1420 |                     "$alias.deleted" => false,
 1421 |                 ])
 1422 |                 ->where(["$alias.$key!=" => null])
 1423 |                 ->build();
 1424 | 
 1425 |             return ['id=s' =>  $subQuery];
 1426 |         }
 1427 | 
 1428 |         if (
 1429 |             $relationType == Entity::HAS_MANY ||
 1430 |             $relationType == Entity::HAS_ONE ||
 1431 |             $relationType == Entity::BELONGS_TO ||
 1432 |             $relationType == Entity::HAS_CHILDREN
 1433 |         ) {
 1434 |             $subQuery = QueryBuilder::create()
 1435 |                 ->select(Attribute::ID)
 1436 |                 ->from($this->entityType)
 1437 |                 ->leftJoin($link, $alias)
 1438 |                 ->where([$alias . '.id!=' => null])
 1439 |                 ->build();
 1440 | 
 1441 |             return ['id=s' =>  $subQuery];
 1442 |         }
 1443 | 
 1444 |         throw new RuntimeException("Bad where item. Not supported relation type.");
 1445 |     }
 1446 | 
 1447 |     /**
 1448 |      * @param mixed $value
 1449 |      * @return array<string|int, mixed>
 1450 |      * @throws BadRequest
 1451 |      */
 1452 |     private function processLinkedWith(string $attribute, $value): array
 1453 |     {
 1454 |         $link = $attribute;
 1455 | 
 1456 |         if (!$this->ormDefs->getEntity($this->entityType)->hasRelation($link)) {
 1457 |             throw new BadRequest("Not existing link '$link' in where item.");
 1458 |         }
 1459 | 
 1460 |         $defs = $this->ormDefs->getEntity($this->entityType)->getRelation($link);
 1461 | 
 1462 |         $alias =  $link . 'LinkedWithFilter' . $this->randomStringGenerator->generate();
 1463 | 
 1464 |         if (!$value && !is_array($value)) {
 1465 |             throw new BadRequest("Bad where item. Empty value.");
 1466 |         }
 1467 | 
 1468 |         // @todo Add check for foreign record existence.
 1469 | 
 1470 |         $relationType = $defs->getType();
 1471 | 
 1472 |         if ($relationType == Entity::MANY_MANY) {
 1473 |             $key = $defs->getForeignMidKey();
 1474 |             $nearKey = $defs->getMidKey();
 1475 | 
 1476 |             // IN-sub-query performs faster than EXISTS on MariaDB when multiple IDs.
 1477 |             // Left-join performs faster than inner-join.
 1478 |             // Not joining a foreign table as it affects performance in MySQL.
 1479 |             // MariaDB and PostgreSQL perform fast, MySQL – slow.
 1480 |             return Cond::in(
 1481 |                 Cond::column(Attribute::ID),
 1482 |                 QueryBuilder::create()
 1483 |                     ->select(Attribute::ID)
 1484 |                     ->from($this->entityType)
 1485 |                     ->leftJoin(
 1486 |                         Join::create($link, $alias)
 1487 |                             ->withConditions(
 1488 |                                 Cond::equal(
 1489 |                                     Cond::column("$alias.$nearKey"),
 1490 |                                     Cond::column(Attribute::ID)
 1491 |                                 )
 1492 |                             )
 1493 |                             ->withOnlyMiddle()
 1494 |                     )
 1495 |                     ->where(["$alias.$key" => $value])
 1496 |                     ->build()
 1497 |             )->getRaw();
 1498 |         }
 1499 | 
 1500 |         if (
 1501 |             $relationType == Entity::HAS_MANY ||
 1502 |             $relationType == Entity::HAS_ONE
 1503 |         ) {
 1504 |             $subQuery = QueryBuilder::create()
 1505 |                 ->select(Attribute::ID)
 1506 |                 ->from($this->entityType)
 1507 |                 ->leftJoin($link, $alias)
 1508 |                 ->where([$alias . '.id' => $value])
 1509 |                 ->build();
 1510 | 
 1511 |             return ['id=s' => $subQuery];
 1512 |         }
 1513 | 
 1514 |         if ($relationType == Entity::BELONGS_TO) {
 1515 |             $key = $defs->getKey();
 1516 | 
 1517 |             return [$key => $value];
 1518 |         }
 1519 | 
 1520 |         throw new BadRequest("Bad where item. Not supported relation type.");
 1521 |     }
 1522 | 
 1523 |     /**
 1524 |      * @param mixed $value
 1525 |      * @return array<string|int, mixed>
 1526 |      * @throws BadRequest
 1527 |      */
 1528 |     private function processNotLinkedWith(string $attribute, $value): array
 1529 |     {
 1530 |         $link = $attribute;
 1531 | 
 1532 |         if (!$this->ormDefs->getEntity($this->entityType)->hasRelation($link)) {
 1533 |             throw new BadRequest("Not existing link '$link' in where item.");
 1534 |         }
 1535 | 
 1536 |         $defs = $this->ormDefs->getEntity($this->entityType)->getRelation($link);
 1537 | 
 1538 |         $alias =  $link . 'NotLinkedWithFilter' . $this->randomStringGenerator->generate();
 1539 | 
 1540 |         if (is_null($value)) {
 1541 |             throw new BadRequest("Bad where item. Empty value.");
 1542 |         }
 1543 | 
 1544 |         $relationType = $defs->getType();
 1545 | 
 1546 |         if ($relationType == Entity::MANY_MANY) {
 1547 |             $key = $defs->getForeignMidKey();
 1548 | 
 1549 |             // MariaDB and MySQL perform slow, PostgreSQL – fast.
 1550 |             return Cond::not(
 1551 |                 Cond::exists(
 1552 |                     QueryBuilder::create()
 1553 |                         ->from($this->entityType, 'sq')
 1554 |                         ->join(
 1555 |                             Join::create($link, $alias)
 1556 |                                 ->withOnlyMiddle()
 1557 |                         )
 1558 |                         ->where(["$alias.$key" => $value])
 1559 |                         ->where(
 1560 |                             Cond::equal(
 1561 |                                 Cond::column('sq.id'),
 1562 |                                 Cond::column(lcfirst($this->entityType) . '.id')
 1563 |                             )
 1564 |                         )
 1565 |                         ->build()
 1566 |                 )
 1567 |             )->getRaw();
 1568 |         }
 1569 | 
 1570 |         if (
 1571 |             $relationType == Entity::HAS_MANY ||
 1572 |             $relationType == Entity::HAS_ONE
 1573 |         ) {
 1574 |             return Cond::not(
 1575 |                 Cond::exists(
 1576 |                     QueryBuilder::create()
 1577 |                         ->select(Attribute::ID)
 1578 |                         ->from($this->entityType, 'sq')
 1579 |                         ->join($link, $alias)
 1580 |                         ->where(["$alias.id" => $value])
 1581 |                         ->where(['sq.id:' => lcfirst($this->entityType) . '.id'])
 1582 |                         ->build()
 1583 |                 )
 1584 |             )->getRaw();
 1585 |         }
 1586 | 
 1587 |         if ($relationType == Entity::BELONGS_TO) {
 1588 |             $key = $defs->getKey();
 1589 | 
 1590 |             return [$key . '!=' => $value];
 1591 |         }
 1592 | 
 1593 |         throw new BadRequest("Bad where item. Not supported relation type.");
 1594 |     }
 1595 | 
 1596 |     /**
 1597 |      * @param mixed $value
 1598 |      * @return array<string|int, mixed>
 1599 |      * @throws BadRequest
 1600 |      */
 1601 |     private function processLinkedWithAll(string $attribute, $value): array
 1602 |     {
 1603 |         $link = $attribute;
 1604 | 
 1605 |         if (!$this->ormDefs->getEntity($this->entityType)->hasRelation($link)) {
 1606 |             throw new BadRequest("Not existing link '$link' in where item.");
 1607 |         }
 1608 | 
 1609 |         if (!$value && !is_array($value)) {
 1610 |             throw new BadRequest("Bad where item. Empty value.");
 1611 |         }
 1612 | 
 1613 |         if (!is_array($value)) {
 1614 |             $value = [$value];
 1615 |         }
 1616 | 
 1617 |         $defs = $this->ormDefs->getEntity($this->entityType)->getRelation($link);
 1618 | 
 1619 |         $relationType = $defs->getType();
 1620 | 
 1621 |         if ($relationType === Entity::MANY_MANY) {
 1622 |             $key = $defs->getForeignMidKey();
 1623 | 
 1624 |             $whereList = [];
 1625 | 
 1626 |             foreach ($value as $targetId) {
 1627 |                 // Only-middle join performs slower on MariaDB.
 1628 |                 $sq = QueryBuilder::create()
 1629 |                     ->from($this->entityType)
 1630 |                     ->select(Attribute::ID)
 1631 |                     ->leftJoin($link)
 1632 |                     ->where([
 1633 |                         $link . 'Middle.' . $key => $targetId,
 1634 |                     ])
 1635 |                     ->build();
 1636 | 
 1637 |                 $whereList[] = [Attribute::ID . '=s' => $sq];
 1638 |             }
 1639 | 
 1640 |             return $whereList;
 1641 |         }
 1642 | 
 1643 |         if ($relationType === Entity::HAS_MANY) {
 1644 |             $whereList = [];
 1645 | 
 1646 |             foreach ($value as $targetId) {
 1647 |                 $sq = QueryBuilder::create()
 1648 |                     ->from($this->entityType)
 1649 |                     ->select(Attribute::ID)
 1650 |                     ->leftJoin($link)
 1651 |                     ->where([$link . '.id' => $targetId])
 1652 |                     ->build();
 1653 | 
 1654 |                 $whereList[] = [Attribute::ID . '=s' => $sq];
 1655 |             }
 1656 | 
 1657 |             return $whereList;
 1658 |         }
 1659 | 
 1660 |         throw new BadRequest("Bad where item. Not supported relation type.");
 1661 |     }
 1662 | 
 1663 |     private function getSystemTimeZone(): DateTimeZone
 1664 |     {
 1665 |         $timeZone = $this->applicationConfig->getTimeZone();
 1666 | 
 1667 |         try {
 1668 |             return new DateTimeZone($timeZone);
 1669 |         } catch (Exception $e) {
 1670 |             throw new RuntimeException($e->getMessage());
 1671 |         }
 1672 |     }
 1673 | 
 1674 |     /**
 1675 |      * @throws BadRequest
 1676 |      */
 1677 |     private function getTimeZone(?Data $data): DateTimeZone
 1678 |     {
 1679 |         $timeZone = $data instanceof Data\Date ? $data->getTimeZone() : null;
 1680 | 
 1681 |         if (!$timeZone) {
 1682 |             return $this->getSystemTimeZone();
 1683 |         }
 1684 | 
 1685 |         try {
 1686 |             return new DateTimeZone($timeZone);
 1687 |         } catch (Exception $e) {
 1688 |             throw new BadRequest($e->getMessage());
 1689 |         }
 1690 |     }
 1691 | }
===== END FILE: application/Espo/Core/Select/Where/ItemGeneralConverter.php =====

===== FILE: application/Espo/Core/Select/Order/Applier.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select\Order;
   31 | 
   32 | use Espo\Core\Exceptions\BadRequest;
   33 | use Espo\Core\ORM\Type\FieldType;
   34 | use Espo\ORM\Name\Attribute;
   35 | use Espo\ORM\Query\Part\OrderList;
   36 | use Espo\Core\Exceptions\Forbidden;
   37 | use Espo\Core\Select\Order\Item as OrderItem;
   38 | use Espo\Core\Select\Order\Params as OrderParams;
   39 | use Espo\Core\Select\SearchParams;
   40 | use Espo\ORM\Query\SelectBuilder as QueryBuilder;
   41 | 
   42 | use RuntimeException;
   43 | 
   44 | class Applier
   45 | {
   46 |     public function __construct(
   47 |         private string $entityType,
   48 |         private MetadataProvider $metadataProvider,
   49 |         private ItemConverterFactory $itemConverterFactory,
   50 |         private OrdererFactory $ordererFactory
   51 |     ) {}
   52 | 
   53 |     /**
   54 |      * @throws Forbidden
   55 |      * @throws BadRequest
   56 |      */
   57 |     public function apply(QueryBuilder $queryBuilder, OrderParams $params): void
   58 |     {
   59 |         if ($params->forceDefault()) {
   60 |             $this->applyDefaultOrder($queryBuilder, $params->getOrder());
   61 | 
   62 |             return;
   63 |         }
   64 | 
   65 |         $orderBy = $params->getOrderBy();
   66 | 
   67 |         if ($orderBy) {
   68 |             if (
   69 |                 !is_string($orderBy) ||
   70 |                 str_contains($orderBy, '.') ||
   71 |                 str_contains($orderBy, ':')
   72 |             ) {
   73 |                 throw new Forbidden("Complex expressions are forbidden in 'orderBy'.");
   74 |             }
   75 | 
   76 |             if ($this->metadataProvider->isFieldOrderDisabled($this->entityType, $orderBy)) {
   77 |                 throw new Forbidden("Order by the field '$orderBy' is disabled.");
   78 |             }
   79 |         }
   80 | 
   81 |         if ($orderBy === null) {
   82 |             $orderBy = $this->metadataProvider->getDefaultOrderBy($this->entityType);
   83 |         }
   84 | 
   85 |         if (!$orderBy) {
   86 |             return;
   87 |         }
   88 | 
   89 |         $this->applyOrder($queryBuilder, $orderBy, $params->getOrder());
   90 |     }
   91 | 
   92 |     /**
   93 |      * @param SearchParams::ORDER_ASC|SearchParams::ORDER_DESC|null $order
   94 |      * @throws BadRequest
   95 |      */
   96 |     private function applyDefaultOrder(QueryBuilder $queryBuilder, ?string $order): void
   97 |     {
   98 |         $orderBy = $this->metadataProvider->getDefaultOrderBy($this->entityType);
   99 | 
  100 |         if (!$orderBy) {
  101 |             $queryBuilder->order(Attribute::ID, $order);
  102 | 
  103 |             return;
  104 |         }
  105 | 
  106 |         if (!$order) {
  107 |             $order = $this->metadataProvider->getDefaultOrder($this->entityType);
  108 | 
  109 |             if ($order && strtolower($order) === 'desc') {
  110 |                 $order = SearchParams::ORDER_DESC;
  111 |             } else if ($order && strtolower($order) === 'asc') {
  112 |                 $order = SearchParams::ORDER_ASC;
  113 |             } else if ($order !== null) {
  114 |                 throw new RuntimeException("Bad default order.");
  115 |             }
  116 |         }
  117 | 
  118 |         /** @var SearchParams::ORDER_ASC|SearchParams::ORDER_DESC|null $order */
  119 | 
  120 |         $this->applyOrder($queryBuilder, $orderBy, $order);
  121 |     }
  122 | 
  123 |     /**
  124 |      * @param SearchParams::ORDER_ASC|SearchParams::ORDER_DESC|null $order
  125 |      * @throws BadRequest
  126 |      */
  127 |     private function applyOrder(QueryBuilder $queryBuilder, string $orderBy, ?string $order): void
  128 |     {
  129 |         if (!$orderBy) {
  130 |             throw new RuntimeException("Could not apply empty order.");
  131 |         }
  132 | 
  133 |         if ($order === null) {
  134 |             $order = SearchParams::ORDER_ASC;
  135 |         }
  136 | 
  137 |         $hasOrderer = $this->ordererFactory->has($this->entityType, $orderBy);
  138 | 
  139 |         if ($hasOrderer) {
  140 |             $orderer = $this->ordererFactory->create($this->entityType, $orderBy);
  141 | 
  142 |             $orderer->apply(
  143 |                 $queryBuilder,
  144 |                 OrderItem::create($orderBy, $order)
  145 |             );
  146 | 
  147 |             if ($order !== Attribute::ID) {
  148 |                 $queryBuilder->order(Attribute::ID, $order);
  149 |             }
  150 | 
  151 |             return;
  152 |         }
  153 | 
  154 |         $resultOrderBy = $orderBy;
  155 | 
  156 |         $type = $this->metadataProvider->getFieldType($this->entityType, $orderBy);
  157 | 
  158 |         $hasItemConverter = $this->itemConverterFactory->has($this->entityType, $orderBy);
  159 | 
  160 |         if ($hasItemConverter) {
  161 |             $converter = $this->itemConverterFactory->create($this->entityType, $orderBy);
  162 | 
  163 |             $resultOrderBy = $this->orderListToArray(
  164 |                 $converter->convert(
  165 |                     OrderItem::create($orderBy, $order)
  166 |                 )
  167 |             );
  168 |         } else if (in_array($type, [FieldType::LINK, FieldType::FILE, FieldType::IMAGE, FieldType::LINK_ONE])) {
  169 |             $resultOrderBy .= 'Name';
  170 |         } else if ($type === FieldType::LINK_PARENT) {
  171 |             $resultOrderBy .= 'Type';
  172 |         } else if (
  173 |             !$this->metadataProvider->hasAttribute($this->entityType, $orderBy)
  174 |         ) {
  175 |             throw new BadRequest("Order by non-existing field '$orderBy'.");
  176 |         }
  177 | 
  178 |         $orderByAttribute = null;
  179 | 
  180 |         if (!is_array($resultOrderBy)) {
  181 |             $orderByAttribute = $resultOrderBy;
  182 | 
  183 |             $resultOrderBy = [
  184 |                 [$resultOrderBy, $order]
  185 |             ];
  186 |         }
  187 | 
  188 |         if (
  189 |             $orderBy !== Attribute::ID &&
  190 |             (
  191 |                 !$orderByAttribute ||
  192 |                 !$this->metadataProvider->isAttributeParamUniqueTrue($this->entityType, $orderByAttribute)
  193 |             ) &&
  194 |             $this->metadataProvider->hasAttribute($this->entityType, Attribute::ID)
  195 |         ) {
  196 |             $resultOrderBy[] = [Attribute::ID, $order];
  197 |         }
  198 | 
  199 |         $queryBuilder->order($resultOrderBy);
  200 |     }
  201 | 
  202 |     /**
  203 |      * @return array<array{string, string}>
  204 |      */
  205 |     private function orderListToArray(OrderList $orderList): array
  206 |     {
  207 |         $list = [];
  208 | 
  209 |         foreach ($orderList as $order) {
  210 |             $list[] = [
  211 |                 $order->getExpression()->getValue(),
  212 |                 $order->getDirection(),
  213 |             ];
  214 |         }
  215 | 
  216 |         return $list;
  217 |     }
  218 | }
===== END FILE: application/Espo/Core/Select/Order/Applier.php =====

===== FILE: application/Espo/Core/Select/Text/Applier.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select\Text;
   31 | 
   32 | use Espo\Core\Select\Text\FullTextSearch\Data as FullTextSearchData;
   33 | use Espo\Core\Select\Text\FullTextSearch\DataComposerFactory as FullTextSearchDataComposerFactory;
   34 | use Espo\Core\Select\Text\FullTextSearch\DataComposer\Params as FullTextSearchDataComposerParams;
   35 | use Espo\Core\Select\Text\Filter\Data as FilterData;
   36 | use Espo\ORM\Query\SelectBuilder as QueryBuilder;
   37 | use Espo\ORM\Query\Part\Order as OrderExpr;
   38 | use Espo\ORM\Query\Part\Expression as Expr;
   39 | use Espo\ORM\Query\Part\WhereItem;
   40 | use Espo\Entities\User;
   41 | 
   42 | class Applier
   43 | {
   44 |     /** @todo Move to metadata. */
   45 |     private ?int $fullTextRelevanceThreshold = null;
   46 |     /** @todo Move to metadata. */
   47 |     private int $fullTextOrderRelevanceDivider = 5;
   48 | 
   49 |     private const DEFAULT_FT_ORDER = self::FT_ORDER_COMBINED;
   50 |     private const DEFAULT_ATTRIBUTE_LIST = ['name'];
   51 | 
   52 |     private const FT_ORDER_COMBINED = 0;
   53 |     private const FT_ORDER_RELEVANCE = 1;
   54 |     private const FT_ORDER_ORIGINAL = 3;
   55 | 
   56 |     public function __construct(
   57 |         private string $entityType,
   58 |         private User $user,
   59 |         private MetadataProvider $metadataProvider,
   60 |         private FullTextSearchDataComposerFactory $fullTextSearchDataComposerFactory,
   61 |         private FilterFactory $filterFactory,
   62 |         private ConfigProvider $config
   63 |     ) {}
   64 | 
   65 |     /** @noinspection PhpUnusedParameterInspection */
   66 |     public function apply(QueryBuilder $queryBuilder, string $filter, FilterParams $params): void
   67 |     {
   68 |         $forceFullText = false;
   69 |         $skipFullText = false;
   70 | 
   71 |         if (mb_strpos($filter, 'ft:') === 0) {
   72 |             $filter = mb_substr($filter, 3);
   73 |             $forceFullText = true;
   74 |         }
   75 | 
   76 |         $fullTextData = $this->composeFullTextSearchData($filter);
   77 | 
   78 |         if ($fullTextData && !$forceFullText && $this->toSkipFullText($filter)) {
   79 |             $skipFullText = true;
   80 |         }
   81 | 
   82 |         $fullTextWhere = $fullTextData && !$skipFullText ?
   83 |             $this->processFullTextSearch($queryBuilder, $fullTextData) : null;
   84 | 
   85 |         $fieldList = $this->getFieldList($forceFullText, $fullTextData);
   86 |         $filterData = $this->prepareFilterData($filter, $fieldList, $forceFullText, $fullTextWhere);
   87 | 
   88 |         $this->applyFilter($queryBuilder, $filterData);
   89 |     }
   90 | 
   91 |     private function composeFullTextSearchData(string $filter): ?FullTextSearchData
   92 |     {
   93 |         $composer = $this->fullTextSearchDataComposerFactory->create($this->entityType);
   94 | 
   95 |         $params = FullTextSearchDataComposerParams::create();
   96 | 
   97 |         return $composer->compose($filter, $params);
   98 |     }
   99 | 
  100 |     private function processFullTextSearch(QueryBuilder $queryBuilder, FullTextSearchData $data): WhereItem
  101 |     {
  102 |         $expression = $data->getExpression();
  103 | 
  104 |         $orderType = self::DEFAULT_FT_ORDER;
  105 | 
  106 |         $orderTypeMap = [
  107 |             'combined' => self::FT_ORDER_COMBINED,
  108 |             'relevance' => self::FT_ORDER_RELEVANCE,
  109 |             'original' => self::FT_ORDER_ORIGINAL,
  110 |         ];
  111 | 
  112 |         $mOrderType = $this->metadataProvider->getFullTextSearchOrderType($this->entityType);
  113 | 
  114 |         if ($mOrderType) {
  115 |             $orderType = $orderTypeMap[$mOrderType];
  116 |         }
  117 | 
  118 |         $previousOrderBy = $queryBuilder->build()->getOrder();
  119 | 
  120 |         $hasOrderBy = !empty($previousOrderBy);
  121 | 
  122 |         if (!$hasOrderBy || $orderType === self::FT_ORDER_RELEVANCE) {
  123 |             $queryBuilder->order([
  124 |                 OrderExpr::create($expression)->withDesc()
  125 |             ]);
  126 |         } else if ($orderType === self::FT_ORDER_COMBINED) {
  127 |             $orderExpression =
  128 |                 Expr::round(
  129 |                     Expr::divide($expression, $this->fullTextOrderRelevanceDivider)
  130 |                 );
  131 | 
  132 |             $newOrderBy = array_merge(
  133 |                 [OrderExpr::create($orderExpression)->withDesc()],
  134 |                 $previousOrderBy
  135 |             );
  136 | 
  137 |             $queryBuilder->order($newOrderBy);
  138 |         }
  139 | 
  140 |         if ($this->fullTextRelevanceThreshold) {
  141 |             return Expr::greaterOrEqual(
  142 |                 $expression,
  143 |                 $this->fullTextRelevanceThreshold
  144 |             );
  145 |         }
  146 | 
  147 |         return Expr::notEqual($expression, 0);
  148 |     }
  149 | 
  150 |     private function toSkipFullText(string $filter): bool
  151 |     {
  152 |         $min = $this->config->getFullTextSearchMinLength();
  153 | 
  154 |         if ($min === null || strlen($filter) >= $min) {
  155 |             return false;
  156 |         }
  157 | 
  158 |         return
  159 |             !str_contains($filter, '*') &&
  160 |             !str_contains($filter, '"') &&
  161 |             !str_contains($filter, '+') &&
  162 |             !str_contains($filter, '-');
  163 |     }
  164 | 
  165 |     /**
  166 |      * @return string[]
  167 |      */
  168 |     private function getFieldList(bool $forceFullTextSearch, ?FullTextSearchData $fullTextData): array
  169 |     {
  170 |         if ($forceFullTextSearch) {
  171 |             return [];
  172 |         }
  173 | 
  174 |         $fullTextFieldList = $fullTextData ? $fullTextData->getFieldList() : [];
  175 | 
  176 |         return array_filter(
  177 |             $this->metadataProvider->getTextFilterAttributeList($this->entityType) ?? self::DEFAULT_ATTRIBUTE_LIST,
  178 |             fn ($field) => !in_array($field, $fullTextFieldList)
  179 |         );
  180 |     }
  181 | 
  182 |     /**
  183 |      * @param string[] $fieldList
  184 |      * @param ?WhereItem $fullTextWhere
  185 |      */
  186 |     private function prepareFilterData(
  187 |         string $filter,
  188 |         array $fieldList,
  189 |         bool $forceFullTextSearch,
  190 |         ?WhereItem $fullTextWhere
  191 |     ): FilterData {
  192 | 
  193 |         $skipWildcards = false;
  194 | 
  195 |         if (mb_strpos($filter, '*') !== false) {
  196 |             $skipWildcards = true;
  197 |             $filter = str_replace('*', '%', $filter);
  198 |         }
  199 | 
  200 |         return FilterData::create($filter, $fieldList)
  201 |             ->withSkipWildcards($skipWildcards)
  202 |             ->withForceFullTextSearch($forceFullTextSearch)
  203 |             ->withFullTextSearchWhereItem($fullTextWhere);
  204 |     }
  205 | 
  206 |     private function applyFilter(QueryBuilder $queryBuilder, FilterData $filterData): void
  207 |     {
  208 |         $filterObj = $this->filterFactory->create($this->entityType, $this->user);
  209 | 
  210 |         $filterObj->apply($queryBuilder, $filterData);
  211 |     }
  212 | }
===== END FILE: application/Espo/Core/Select/Text/Applier.php =====

===== FILE: application/Espo/Core/Select/Text/FullTextSearch/DefaultDataComposer.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select\Text\FullTextSearch;
   31 | 
   32 | use Espo\Core\Utils\Config;
   33 | use Espo\Core\Select\Text\MetadataProvider;
   34 | use Espo\Core\Select\Text\FullTextSearch\DataComposer\Params;
   35 | use Espo\ORM\Query\Part\Expression\Util as ExpressionUtil;
   36 | use Espo\ORM\Query\Part\Expression;
   37 | 
   38 | class DefaultDataComposer implements DataComposer
   39 | {
   40 |     /** @var array<Mode::*, string>*/
   41 |     private array $functionMap = [
   42 |         Mode::BOOLEAN => 'MATCH_BOOLEAN',
   43 |         Mode::NATURAL_LANGUAGE => 'MATCH_NATURAL_LANGUAGE',
   44 |     ];
   45 | 
   46 |     public function __construct(
   47 |         private string $entityType,
   48 |         private Config $config,
   49 |         private MetadataProvider $metadataProvider
   50 |     ) {}
   51 | 
   52 |     public function compose(string $filter, Params $params): ?Data
   53 |     {
   54 |         if ($this->config->get('fullTextSearchDisabled')) {
   55 |             return null;
   56 |         }
   57 | 
   58 |         $columnList = $this->metadataProvider->getFullTextSearchColumnList($this->entityType) ?? [];
   59 | 
   60 |         if (!count($columnList)) {
   61 |             return null;
   62 |         }
   63 | 
   64 |         $fieldList = [];
   65 | 
   66 |         foreach ($this->getTextFilterFieldList() as $field) {
   67 |             if (str_contains($field, '.')) {
   68 |                 continue;
   69 |             }
   70 | 
   71 |             if ($this->metadataProvider->isFieldNotStorable($this->entityType, $field)) {
   72 |                 continue;
   73 |             }
   74 | 
   75 |             if (!$this->metadataProvider->isFullTextSearchSupportedForField($this->entityType, $field)) {
   76 |                 continue;
   77 |             }
   78 | 
   79 |             $fieldList[] = $field;
   80 |         }
   81 | 
   82 |         if (!count($fieldList)) {
   83 |             return null;
   84 |         }
   85 | 
   86 |         $preparedFilter = $this->prepareFilter($filter, $params);
   87 | 
   88 |         $mode = Mode::BOOLEAN;
   89 | 
   90 |         if (
   91 |             mb_strpos($preparedFilter, ' ') === false &&
   92 |             mb_strpos($preparedFilter, '+') === false &&
   93 |             mb_strpos($preparedFilter, ' -') === false &&
   94 |             mb_strpos($preparedFilter, '-') !== 0 &&
   95 |             mb_strpos($preparedFilter, '*') === false
   96 |         ) {
   97 |             $mode = Mode::NATURAL_LANGUAGE;
   98 |         }
   99 | 
  100 |         if ($mode === Mode::BOOLEAN) {
  101 |             $preparedFilter = str_replace('@', '*', $preparedFilter);
  102 |         }
  103 | 
  104 |         $argumentList = array_merge(
  105 |             array_map(fn ($item) => Expression::column($item), $columnList),
  106 |             [$preparedFilter]
  107 |         );
  108 | 
  109 |         $function = $this->functionMap[$mode];
  110 | 
  111 |         $expression = ExpressionUtil::composeFunction($function, ...$argumentList);
  112 | 
  113 |         return new Data(
  114 |             $expression,
  115 |             $fieldList,
  116 |             $columnList,
  117 |             $mode
  118 |         );
  119 |     }
  120 | 
  121 |     private function prepareFilter(string $filter, Params $params): string
  122 |     {
  123 |         $filter = str_replace('%', '*', $filter);
  124 |         $filter = str_replace(['(', ')'], '', $filter);
  125 |         $filter = str_replace('"*', '"', $filter);
  126 |         $filter = str_replace('*"', '"', $filter);
  127 | 
  128 |         while (str_contains($filter, '**')) {
  129 |             $filter = trim(
  130 |                 str_replace('**', '*', $filter)
  131 |             );
  132 |         }
  133 | 
  134 |         while (mb_substr($filter, -2) === ' *') {
  135 |             $filter = trim(
  136 |                 mb_substr($filter, 0, mb_strlen($filter) - 2)
  137 |             );
  138 |         }
  139 | 
  140 |         $filter = str_replace(['+-', '--', '-+', '++', '+*', '-*'], '', $filter);
  141 | 
  142 |         while (str_contains($filter, '+ ')) {
  143 |             $filter = str_replace('+ ', '', $filter);
  144 |         }
  145 | 
  146 |         while (str_contains($filter, '- ')) {
  147 |             $filter = str_replace('- ', '', $filter);
  148 |         }
  149 | 
  150 |         while (in_array(substr($filter, -1), ['-', '+'])) {
  151 |             $filter = substr($filter, 0, -1);
  152 |         }
  153 | 
  154 |         if ($filter === '*') {
  155 |             $filter = '';
  156 |         }
  157 | 
  158 |         return $filter;
  159 |     }
  160 | 
  161 |     /**
  162 |      * @return string[]
  163 |      */
  164 |     private function getTextFilterFieldList(): array
  165 |     {
  166 |         return $this->metadataProvider->getTextFilterAttributeList($this->entityType) ?? ['name'];
  167 |     }
  168 | }
===== END FILE: application/Espo/Core/Select/Text/FullTextSearch/DefaultDataComposer.php =====

===== FILE: application/Espo/ORM/QueryComposer/BaseQueryComposer.php (EXCERPT: lines 1-205,223-231,617-699,880-1133,1180-1246,1257-1363,1392-1525,2156-2296,2368-2894,2919-2963,3436-3508; other lines omitted) =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\ORM\QueryComposer;
   31 | 
   32 | use Espo\Core\ORM\Type\FieldType;
   33 | use Espo\ORM\Defs\Params\AttributeParam;
   34 | use Espo\ORM\Defs\Params\EntityParam;
   35 | use Espo\ORM\Defs\Params\IndexParam;
   36 | use Espo\ORM\Defs\Params\RelationParam;
   37 | use Espo\ORM\Entity;
   38 | use Espo\ORM\EntityFactory;
   39 | use Espo\ORM\BaseEntity;
   40 | use Espo\ORM\EventDispatcher;
   41 | use Espo\ORM\Metadata;
   42 | use Espo\ORM\Mapper\Helper;
   43 | use Espo\ORM\Name\Attribute;
   44 | use Espo\ORM\Query\Part\Expression;
   45 | use Espo\ORM\Query\Query;
   46 | use Espo\ORM\Query\SelectingQuery;
   47 | use Espo\ORM\Query\Select;
   48 | use Espo\ORM\Query\Update;
   49 | use Espo\ORM\Query\Insert;
   50 | use Espo\ORM\Query\Delete;
   51 | use Espo\ORM\Query\Union;
   52 | use Espo\ORM\QueryComposer\Part\FunctionConverterFactory;
   53 | 
   54 | use Espo\ORM\Type\AttributeType;
   55 | use PDO;
   56 | use RuntimeException;
   57 | use LogicException;
   58 | 
   59 | use const STR_PAD_LEFT;
   60 | 
   61 | /**
   62 |  * Composes SQL queries.
   63 |  *
   64 |  * @todo Break into sub-classes. Put sub-classes into `\Part` namespace.
   65 |  * @todo Use entityDefs. Don't use methods of BaseEntity.
   66 |  */
   67 | abstract class BaseQueryComposer implements QueryComposer
   68 | {
   69 |     /**
   70 |      * @var string[]
   71 |      * @todo Remove.
   72 |      */
   73 |     protected const PARAM_LIST = [
   74 |         'select',
   75 |         'whereClause',
   76 |         'offset',
   77 |         'limit',
   78 |         'order',
   79 |         'orderBy',
   80 |         'customWhere',
   81 |         'customJoin',
   82 |         'joins',
   83 |         'leftJoins',
   84 |         'distinct',
   85 |         'joinConditions',
   86 |         'groupBy',
   87 |         'havingClause',
   88 |         'customHaving',
   89 |         'skipTextColumns',
   90 |         'maxTextColumnsLength',
   91 |         'useIndex',
   92 |         'withDeleted',
   93 |         'set',
   94 |         'from',
   95 |         'fromAlias',
   96 |         'fromQuery',
   97 |         'forUpdate',
   98 |         'forShare',
   99 |     ];
  100 | 
  101 |     /** @var string[] */
  102 |     protected const SQL_OPERATORS = [
  103 |         'OR',
  104 |         'AND',
  105 |     ];
  106 | 
  107 |     protected const EXISTS_OPERATOR = 'EXISTS';
  108 | 
  109 |     /** @var string[] */
  110 |     private array $comparisonOperators = [
  111 |         '!=s',
  112 |         '=s',
  113 |         '!=',
  114 |         '!*',
  115 |         '*',
  116 |         '>=',
  117 |         '<=',
  118 |         '>',
  119 |         '<',
  120 |         '=',
  121 |         '>=any',
  122 |         '<=any',
  123 |         '>any',
  124 |         '<any',
  125 |         '!=any',
  126 |         '=any',
  127 |         '>=all',
  128 |         '<=all',
  129 |         '>all',
  130 |         '<all',
  131 |         '!=all',
  132 |         '=all',
  133 |     ];
  134 | 
  135 |     /** @var array<string, string> */
  136 |     protected array $comparisonOperatorMap = [
  137 |         '!=s' => 'NOT IN',
  138 |         '=s' => 'IN',
  139 |         '!=' => '<>',
  140 |         '!*' => 'NOT LIKE',
  141 |         '*' => 'LIKE',
  142 |         '>=any' => '>= ANY',
  143 |         '<=any' => '<= ANY',
  144 |         '>any' => '> ANY',
  145 |         '<any' => '< ANY',
  146 |         '!=any' => '<> ANY',
  147 |         '=any' => '= ANY',
  148 |         '>=all' => '>= ALL',
  149 |         '<=all' => '<= ALL',
  150 |         '>all' => '> ALL',
  151 |         '<all' => '< ALL',
  152 |         '!=all' => '<> ALL',
  153 |         '=all' => '= ALL',
  154 |     ];
  155 | 
  156 |     /** @var array<string, string> */
  157 |     protected array $comparisonFunctionOperatorMap = [
  158 |         'LIKE' => 'LIKE',
  159 |         'NOT_LIKE' => 'NOT LIKE',
  160 |         'EQUAL' => '=',
  161 |         'NOT_EQUAL' => '<>',
  162 |         'GREATER_THAN' => '>',
  163 |         'LESS_THAN' => '<',
  164 |         'GREATER_THAN_OR_EQUAL' => '>=',
  165 |         'LESS_THAN_OR_EQUAL' => '<=',
  166 |         'IS_NULL' => 'IS NULL',
  167 |         'IS_NOT_NULL' => 'IS NOT NULL',
  168 |         'IN' => 'IN',
  169 |         'NOT_IN' => 'NOT IN',
  170 |     ];
  171 | 
  172 |     /** @var array<string, string> */
  173 |     protected array $mathFunctionOperatorMap = [
  174 |         'ADD' => '+',
  175 |         'SUB' => '-',
  176 |         'MUL' => '*',
  177 |         'DIV' => '/',
  178 |         'MOD' => '%',
  179 |     ];
  180 | 
  181 |     protected const SELECT_METHOD = 'SELECT';
  182 |     protected const DELETE_METHOD = 'DELETE';
  183 |     protected const UPDATE_METHOD = 'UPDATE';
  184 |     protected const INSERT_METHOD = 'INSERT';
  185 | 
  186 |     protected string $identifierQuoteCharacter = '`';
  187 | 
  188 |     protected int $aliasMaxLength = 256;
  189 | 
  190 |     protected bool $indexHints = true;
  191 |     protected bool $skipForeignIfForUpdate = false;
  192 | 
  193 |     protected EntityFactory $entityFactory;
  194 |     protected PDO $pdo;
  195 |     protected Metadata $metadata;
  196 |     protected ?FunctionConverterFactory $functionConverterFactory;
  197 |     protected Helper $helper;
  198 | 
  199 |     /** @var array<string, string> */
  200 |     protected array $attributeDbMapCache = [];
  201 |     /** @var array<string, array<string, string>> */
  202 |     protected $aliasesCache = [];
  203 |     /** @var array<string, Entity> */
  204 |     protected $seedCache = [];
  205 | 
      | ... lines 206-222 omitted ...
  223 |     protected function quoteIdentifier(string $string): string
  224 |     {
  225 |         return $this->identifierQuoteCharacter . $string . $this->identifierQuoteCharacter;
  226 |     }
  227 | 
  228 |     protected function quoteColumn(string $column): string
  229 |     {
  230 |         return $column;
  231 |     }
      | ... lines 232-616 omitted ...
  617 |     /**
  618 |      * @param array<string, mixed>|null $params
  619 |      */
  620 |     protected function createSelectQueryInternal(?array $params = null): string
  621 |     {
  622 |         $params = $this->normalizeParams(self::SELECT_METHOD, $params);
  623 | 
  624 |         $entityType = $params['from'] ?? null;
  625 |         $fromQuery = $params['fromQuery'] ?? null;
  626 |         $fromAlias = $params['fromAlias'] ?? null;
  627 |         $whereClause = $params['whereClause'] ?? [];
  628 |         $havingClause = $params['havingClause'] ?? [];
  629 | 
  630 |         if ($entityType === null && !$fromQuery) {
  631 |             return $this->createSelectQueryNoFrom($params);
  632 |         }
  633 | 
  634 |         $entity = $this->getSeed($entityType);
  635 | 
  636 |         if (!$params['withDeleted'] && $entity->hasAttribute(Attribute::DELETED)) {
  637 |             $whereClause = $whereClause + [Attribute::DELETED => false];
  638 |         }
  639 | 
  640 |         $wherePart = $this->getWherePart($entity, $whereClause, 'AND', $params);
  641 |         $havingPart = $havingClause ? $this->getWherePart($entity, $havingClause, 'AND', $params) : null;
  642 |         $orderPart = $this->getOrderPart($entity, $params['orderBy'], $params['order'], $params);
  643 |         $selectPart = $this->getSelectPart($entity, $params);
  644 |         $selectPart .= $this->getAdditionalSelect($entity, $params) ?? '';
  645 |         $tailPart = $this->getSelectTailPart($params);
  646 |         $joinsPart = $this->getJoinsPart($entity, $params, true);
  647 |         $groupByPart = $this->getGroupByPart($entity, $params);
  648 | 
  649 |         // @todo remove 'customWhere' support
  650 |         if (!empty($params['customWhere'])) {
  651 |             if ($wherePart) {
  652 |                 $wherePart .= ' ';
  653 |             }
  654 | 
  655 |             $wherePart .= $params['customWhere'];
  656 |         }
  657 | 
  658 |         // @todo remove 'customHaving' support
  659 |         if (!empty($params['customHaving'])) {
  660 |             if (!empty($havingPart)) {
  661 |                 $havingPart .= ' ';
  662 |             }
  663 | 
  664 |             $havingPart .= $params['customHaving'];
  665 |         }
  666 | 
  667 |         $indexKeyList = $entityType ?
  668 |             $this->getIndexKeyList($entityType, $params) : null;
  669 | 
  670 |         /** @noinspection PhpDeprecationInspection */
  671 |         $fromAlias = $fromAlias ?
  672 |             $this->sanitize($fromAlias) : null;
  673 | 
  674 |         $fromPart = $fromQuery ?
  675 |             '(' . $this->composeSelecting($fromQuery) . ')' :
  676 |             (
  677 |                 $entityType ?
  678 |                     $this->quoteIdentifier($this->toDb($entityType)) : null
  679 |             );
  680 | 
  681 |         /** @var string $selectPart */
  682 |         /** @var string $fromAlias */
  683 | 
  684 |         return $this->composeSelectQuery(
  685 |             $fromPart,
  686 |             $selectPart,
  687 |             $fromAlias,
  688 |             $joinsPart,
  689 |             $wherePart,
  690 |             $orderPart,
  691 |             $params['offset'],
  692 |             $params['limit'],
  693 |             $params['distinct'],
  694 |             $groupByPart,
  695 |             $havingPart,
  696 |             $indexKeyList,
  697 |             $tailPart
  698 |         );
  699 |     }
      | ... lines 700-879 omitted ...
  880 |     /**
  881 |      * @param string[] $argumentPartList
  882 |      * @param array<string, mixed> $params
  883 |      */
  884 |     protected function getFunctionPart(
  885 |         string $function,
  886 |         string $part,
  887 |         array $params,
  888 |         string $entityType,
  889 |         bool $distinct,
  890 |         array $argumentPartList = []
  891 |     ): string {
  892 | 
  893 |         $isBuiltIn = in_array($function, Functions::FUNCTION_LIST);
  894 | 
  895 |         if (
  896 |             !$isBuiltIn &&
  897 |             (
  898 |                 !$this->functionConverterFactory ||
  899 |                 !$this->functionConverterFactory->isCreatable($function)
  900 |             )
  901 |         ) {
  902 |             throw new RuntimeException("ORM Query: Not allowed function '$function'.");
  903 |         }
  904 | 
  905 |         if (in_array($function, ['MATCH_BOOLEAN', 'MATCH_NATURAL_LANGUAGE'])) {
  906 |             if (count($argumentPartList) < 2) {
  907 |                 throw new RuntimeException("Not enough arguments for MATCH function.");
  908 |             }
  909 | 
  910 |             $queryPart = end($argumentPartList);
  911 |             $columnsPart = implode(', ', array_splice($argumentPartList, 0, -1));
  912 |             $modePart = $function === 'MATCH_BOOLEAN' ?
  913 |                 'IN BOOLEAN MODE' : 'IN NATURAL LANGUAGE MODE';
  914 | 
  915 |             return "MATCH ($columnsPart) AGAINST ($queryPart $modePart)";
  916 |         }
  917 | 
  918 |         if (str_starts_with($function, 'YEAR_') && $function !== 'YEAR_NUMBER') {
  919 |             $fiscalShift = substr($function, 5);
  920 | 
  921 |             if (is_numeric($fiscalShift)) {
  922 |                 $fiscalShift = (int) $fiscalShift;
  923 |                 $fiscalFirstMonth = $fiscalShift + 1;
  924 | 
  925 |                 return
  926 |                     "CASE WHEN MONTH($part) >= $fiscalFirstMonth THEN ".
  927 |                     "YEAR($part) ".
  928 |                     "ELSE YEAR($part) - 1 END";
  929 |             }
  930 |         }
  931 | 
  932 |         if (str_starts_with($function, 'QUARTER_') && $function !== 'QUARTER_NUMBER') {
  933 |             $fiscalShift = substr($function, 8);
  934 | 
  935 |             if (is_numeric($fiscalShift)) {
  936 |                 $fiscalShift = (int) $fiscalShift;
  937 |                 $fiscalFirstMonth = $fiscalShift + 1;
  938 |                 $fiscalDistractedMonth = $fiscalFirstMonth < 4 ?
  939 |                     12 - $fiscalFirstMonth :
  940 |                     12 - $fiscalFirstMonth + 1;
  941 | 
  942 |                 return
  943 |                     "CASE WHEN MONTH($part) >= $fiscalFirstMonth THEN ".
  944 |                     "CONCAT(YEAR($part), '_', FLOOR((MONTH($part) - $fiscalFirstMonth) / 3) + 1) ".
  945 |                     "ELSE CONCAT(YEAR($part) - 1, '_', CEIL((MONTH($part) + $fiscalDistractedMonth) / 3)) END";
  946 |             }
  947 |         }
  948 | 
  949 |         if ($function === 'TZ') {
  950 |             return $this->getFunctionPartTZ($argumentPartList);
  951 |         }
  952 | 
  953 |         if (in_array($function, Functions::COMPARISON_FUNCTION_LIST)) {
  954 |             if (count($argumentPartList) < 2) {
  955 |                 throw new RuntimeException("Not enough arguments for function '$function'.");
  956 |             }
  957 | 
  958 |             $operator = $this->comparisonFunctionOperatorMap[$function];
  959 | 
  960 |             return $argumentPartList[0] . ' ' . $operator . ' ' . $argumentPartList[1];
  961 |         }
  962 | 
  963 |         if (in_array($function, Functions::MATH_OPERATION_FUNCTION_LIST)) {
  964 |             if (count($argumentPartList) < 2) {
  965 |                 throw new RuntimeException("ORM Query: Not enough arguments for function '$function'.");
  966 |             }
  967 | 
  968 |             $operator = $this->mathFunctionOperatorMap[$function];
  969 | 
  970 |             return '(' . implode(' ' . $operator . ' ', $argumentPartList) . ')';
  971 |         }
  972 | 
  973 |         if (in_array($function, ['IN', 'NOT_IN'])) {
  974 |             $operator = $this->comparisonFunctionOperatorMap[$function];
  975 | 
  976 |             if (count($argumentPartList) < 2) {
  977 |                 throw new RuntimeException("ORM Query: Not enough arguments for function '$function'.");
  978 |             }
  979 | 
  980 |             $operatorArgumentList = $argumentPartList;
  981 | 
  982 |             array_shift($operatorArgumentList);
  983 | 
  984 |             return $argumentPartList[0] .  ' ' . $operator . ' (' . implode(', ', $operatorArgumentList) . ')';
  985 |         }
  986 | 
  987 |         if (in_array($function, ['IS_NULL', 'IS_NOT_NULL'])) {
  988 |             $operator = $this->comparisonFunctionOperatorMap[$function];
  989 | 
  990 |             return $part . ' ' . $operator;
  991 |         }
  992 | 
  993 |         if (in_array($function, ['OR', 'AND'])) {
  994 |             return '(' . implode(' ' . $function . ' ', $argumentPartList) . ')';
  995 |         }
  996 | 
  997 |         if (!$isBuiltIn && $this->functionConverterFactory) {
  998 |             return $this->getFunctionPartFromFactory($function, $argumentPartList);
  999 |         }
 1000 | 
 1001 |         switch ($function) {
 1002 |             case 'SWITCH':
 1003 |                 if (count($argumentPartList) < 2) {
 1004 |                     throw new RuntimeException("Not enough arguments for SWITCH function.");
 1005 |                 }
 1006 | 
 1007 |                 $part = "CASE";
 1008 | 
 1009 |                 for ($i = 0; $i < floor(count($argumentPartList) / 2); $i++) {
 1010 |                     $whenPart = $argumentPartList[$i * 2];
 1011 |                     $thenPart = $argumentPartList[$i * 2 + 1];
 1012 | 
 1013 |                     $part .= " WHEN $whenPart THEN $thenPart";
 1014 |                 }
 1015 | 
 1016 |                 if (count($argumentPartList) % 2) {
 1017 |                     $part .= " ELSE " . end($argumentPartList);
 1018 |                 }
 1019 | 
 1020 |                 $part .= " END";
 1021 | 
 1022 |                 return $part;
 1023 | 
 1024 |             case 'MAP':
 1025 |                 if (count($argumentPartList) < 3) {
 1026 |                     throw new RuntimeException("Not enough arguments for MAP function.");
 1027 |                 }
 1028 | 
 1029 |                 $part = "CASE " . $argumentPartList[0];
 1030 | 
 1031 |                 array_shift($argumentPartList);
 1032 | 
 1033 |                 for ($i = 0; $i < floor(count($argumentPartList) / 2); $i++) {
 1034 |                     $whenPart = $argumentPartList[$i * 2];
 1035 |                     $thenPart = $argumentPartList[$i * 2 + 1];
 1036 | 
 1037 |                     $part .= " WHEN $whenPart THEN $thenPart";
 1038 |                 }
 1039 | 
 1040 |                 if (count($argumentPartList) % 2) {
 1041 |                     $part .= " ELSE " . end($argumentPartList);
 1042 |                 }
 1043 | 
 1044 |                 $part .= " END";
 1045 | 
 1046 |                 return $part;
 1047 | 
 1048 |             case 'MONTH':
 1049 |                 return "DATE_FORMAT($part, '%Y-%m')";
 1050 | 
 1051 |             case 'DAY':
 1052 |                 return "DATE_FORMAT($part, '%Y-%m-%d')";
 1053 | 
 1054 |             case 'WEEK_0':
 1055 |                 return "CONCAT(SUBSTRING(YEARWEEK($part, 6), 1, 4), '/', ".
 1056 |                     "TRIM(LEADING '0' FROM SUBSTRING(YEARWEEK($part, 6), 5, 2)))";
 1057 | 
 1058 |             case 'WEEK':
 1059 |             case 'WEEK_1':
 1060 |                 return "CONCAT(SUBSTRING(YEARWEEK($part, 3), 1, 4), '/', ".
 1061 |                     "TRIM(LEADING '0' FROM SUBSTRING(YEARWEEK($part, 3), 5, 2)))";
 1062 | 
 1063 |             case 'QUARTER':
 1064 |                 return "CONCAT(YEAR($part), '_', QUARTER($part))";
 1065 | 
 1066 |             case 'MONTH_NUMBER':
 1067 |                 $function = 'MONTH';
 1068 |                 break;
 1069 | 
 1070 |             case 'DATE_NUMBER':
 1071 |                 $function = 'DAYOFMONTH';
 1072 |                 break;
 1073 |             case 'YEAR_NUMBER':
 1074 |                 $function = 'YEAR';
 1075 |                 break;
 1076 | 
 1077 |             case 'WEEK_NUMBER_0':
 1078 |                 return "WEEK($part, 6)";
 1079 | 
 1080 |             case 'WEEK_NUMBER':
 1081 |             case 'WEEK_NUMBER_1':
 1082 |                 return "WEEK($part, 3)";
 1083 | 
 1084 |             case 'HOUR_NUMBER':
 1085 |                 $function = 'HOUR';
 1086 |                 break;
 1087 | 
 1088 |             case 'MINUTE_NUMBER':
 1089 |                 $function = 'MINUTE';
 1090 |                 break;
 1091 | 
 1092 |             case 'SECOND_NUMBER':
 1093 |                 $function = 'SECOND';
 1094 |                 break;
 1095 | 
 1096 |             case 'QUARTER_NUMBER':
 1097 |                 $function = 'QUARTER';
 1098 |                 break;
 1099 | 
 1100 |             case 'DAYOFWEEK_NUMBER':
 1101 |                 $function = 'DAYOFWEEK';
 1102 |                 break;
 1103 | 
 1104 |             case 'NOT':
 1105 |                 return 'NOT ' . $part;
 1106 | 
 1107 |             case 'TIMESTAMPDIFF_YEAR':
 1108 |                 return 'TIMESTAMPDIFF(YEAR, ' . implode(', ', $argumentPartList) . ')';
 1109 | 
 1110 |             case 'TIMESTAMPDIFF_MONTH':
 1111 |                 return 'TIMESTAMPDIFF(MONTH, ' . implode(', ', $argumentPartList) . ')';
 1112 | 
 1113 |             case 'TIMESTAMPDIFF_WEEK':
 1114 |                 return 'TIMESTAMPDIFF(WEEK, ' . implode(', ', $argumentPartList) . ')';
 1115 | 
 1116 |             case 'TIMESTAMPDIFF_DAY':
 1117 |                 return 'TIMESTAMPDIFF(DAY, ' . implode(', ', $argumentPartList) . ')';
 1118 | 
 1119 |             case 'TIMESTAMPDIFF_HOUR':
 1120 |                 return 'TIMESTAMPDIFF(HOUR, ' . implode(', ', $argumentPartList) . ')';
 1121 | 
 1122 |             case 'TIMESTAMPDIFF_MINUTE':
 1123 |                 return 'TIMESTAMPDIFF(MINUTE, ' . implode(', ', $argumentPartList) . ')';
 1124 | 
 1125 |             case 'TIMESTAMPDIFF_SECOND':
 1126 |                 return 'TIMESTAMPDIFF(SECOND, ' . implode(', ', $argumentPartList) . ')';
 1127 | 
 1128 |             case 'POSITION_IN_LIST':
 1129 |                 return 'FIELD(' . implode(', ', $argumentPartList) . ')';
 1130 |         }
 1131 | 
 1132 |         return $function . '(' . $part . ')';
 1133 |     }
      | ... lines 1134-1179 omitted ...
 1180 |     /**
 1181 |      * @param array<string, mixed> $params
 1182 |      */
 1183 |     protected function convertComplexExpression(
 1184 |         ?Entity $entity,
 1185 |         string $attribute,
 1186 |         bool $distinct,
 1187 |         array &$params
 1188 |     ): string {
 1189 | 
 1190 |         $function = null;
 1191 | 
 1192 |         if (!$entity) {
 1193 |             $entity = $this->getSeed(null);
 1194 |         }
 1195 | 
 1196 |         $entityType = $entity->getEntityType();
 1197 | 
 1198 |         if (strpos($attribute, ':') && !Util::isArgumentString($attribute)) {
 1199 |             /** @var int $delimiterPosition */
 1200 |             $delimiterPosition = strpos($attribute, ':');
 1201 |             $function = substr($attribute, 0, $delimiterPosition);
 1202 |             $attribute = substr($attribute, $delimiterPosition + 1);
 1203 | 
 1204 |             if (str_starts_with($attribute, '(') && str_ends_with($attribute, ')')) {
 1205 |                 $attribute = substr($attribute, 1, -1);
 1206 |             }
 1207 |         }
 1208 | 
 1209 |         if (!empty($function)) {
 1210 |             /** @noinspection PhpDeprecationInspection */
 1211 |             $function = strtoupper($this->sanitize($function));
 1212 |         }
 1213 | 
 1214 |         $argumentPartList = null;
 1215 | 
 1216 |         if ($function) {
 1217 |             $arguments = $attribute;
 1218 | 
 1219 |             $argumentList = Util::parseArgumentListFromFunctionContent($arguments);
 1220 | 
 1221 |             $argumentPartList = [];
 1222 | 
 1223 |             foreach ($argumentList as $argument) {
 1224 |                 $argumentPartList[] = $this->getFunctionArgumentPart($entity, $argument, $distinct, $params);
 1225 |             }
 1226 | 
 1227 |             $part = implode(', ', $argumentPartList);
 1228 |         } else {
 1229 |             $part = $this->getFunctionArgumentPart($entity, $attribute, $distinct, $params);
 1230 |         }
 1231 | 
 1232 |         if ($function) {
 1233 |             /** @var string[] $argumentPartList */
 1234 | 
 1235 |             $part = $this->getFunctionPart(
 1236 |                 $function,
 1237 |                 $part,
 1238 |                 $params,
 1239 |                 $entityType,
 1240 |                 $distinct,
 1241 |                 $argumentPartList
 1242 |             );
 1243 |         }
 1244 | 
 1245 |         return $part;
 1246 |     }
      | ... lines 1247-1256 omitted ...
 1257 |     /**
 1258 |      * @param array<string, mixed> $params
 1259 |      */
 1260 |     protected function getFunctionArgumentPart(
 1261 |         Entity $entity,
 1262 |         string $attribute,
 1263 |         bool $distinct,
 1264 |         array &$params
 1265 |     ): string {
 1266 | 
 1267 |         $argument = $attribute;
 1268 | 
 1269 |         if (Util::isArgumentString($argument)) {
 1270 |             $isSingleQuote = $argument[0] === "'";
 1271 | 
 1272 |             $string = substr($argument, 1, -1);
 1273 | 
 1274 |             $string = $isSingleQuote ?
 1275 |                 str_replace("\\'", "'", $string) :
 1276 |                 str_replace('\\"', '"', $string);
 1277 | 
 1278 |             return $this->quote($string);
 1279 |         }
 1280 | 
 1281 |         if (Util::isArgumentNumeric($argument)) {
 1282 |             if (filter_var($argument, FILTER_VALIDATE_INT) !== false) {
 1283 |                 $argument = intval($argument);
 1284 |             } else if (filter_var($argument, FILTER_VALIDATE_FLOAT) !== false) {
 1285 |                 $argument = floatval($argument);
 1286 |             }
 1287 | 
 1288 |             return $this->quote($argument);
 1289 |         }
 1290 | 
 1291 |         if (Util::isArgumentBoolOrNull($argument)) {
 1292 |             return strtoupper($argument);
 1293 |         }
 1294 | 
 1295 |         if (strpos($argument, ':')) {
 1296 |             return $this->convertComplexExpression($entity, $argument, $distinct, $params);
 1297 |         }
 1298 | 
 1299 |         $relName = null;
 1300 |         $entityType = $entity->getEntityType();
 1301 | 
 1302 |         if (strpos($argument, '.')) {
 1303 |             list($relName, $attribute) = explode('.', $argument);
 1304 |         }
 1305 | 
 1306 |         if (!empty($relName)) {
 1307 |             /** @noinspection PhpDeprecationInspection */
 1308 |             $relName = $this->sanitize($relName);
 1309 |         }
 1310 | 
 1311 |         $isAlias = false;
 1312 | 
 1313 |         if (!empty($attribute)) {
 1314 |             $isAlias = str_starts_with($attribute, '#');
 1315 | 
 1316 |             /** @noinspection PhpDeprecationInspection */
 1317 |             $attribute = $isAlias ?
 1318 |                 $this->sanitizeSelectAlias($attribute) :
 1319 |                 $this->sanitize($attribute);
 1320 |         }
 1321 | 
 1322 |         if ($attribute !== '') {
 1323 |             $part = !$isAlias ?
 1324 |                 $this->toDb($attribute):
 1325 |                 $attribute;
 1326 |         } else {
 1327 |             $part = '';
 1328 |         }
 1329 | 
 1330 |         if ($relName) {
 1331 |             $part = $this->quoteColumn($relName . '.' . $part);
 1332 | 
 1333 |             $foreignEntityType = $this->getRelationParam($entity, $relName, RelationParam::ENTITY);
 1334 | 
 1335 |             if ($foreignEntityType) {
 1336 |                 $foreignSeed = $this->getSeed($foreignEntityType);
 1337 | 
 1338 |                 $selectForeign = $this->getAttributeParam($foreignSeed, $attribute, 'selectForeign');
 1339 | 
 1340 |                 if (is_array($selectForeign)) {
 1341 |                     $part = $this->getAttributeSql($foreignSeed, $attribute, 'selectForeign', $params, $relName);
 1342 |                 }
 1343 |             }
 1344 | 
 1345 |             return $part;
 1346 |         }
 1347 | 
 1348 |         if (!$isAlias && $this->getAttributeParam($entity, $attribute, 'select')) {
 1349 |             return $this->getAttributeSql($entity, $attribute, 'select', $params);
 1350 |         }
 1351 | 
 1352 |         if ($part === '') {
 1353 |             return $part;
 1354 |         }
 1355 | 
 1356 |         if ($isAlias) {
 1357 |             return $this->quoteColumn($part);
 1358 |         }
 1359 | 
 1360 |         $part = $this->getFromAlias($params, $entityType) . '.' . $part;
 1361 | 
 1362 |         return $this->quoteColumn($part);
 1363 |     }
      | ... lines 1364-1391 omitted ...
 1392 |     /**
 1393 |      * @param array<string, mixed>|null $params
 1394 |      */
 1395 |     protected function getAttributeOrderSql(
 1396 |         Entity $entity,
 1397 |         string $attribute,
 1398 |         ?array &$params,
 1399 |         string $order
 1400 |     ): string {
 1401 | 
 1402 |         $defs = $this->getAttributeParam($entity, $attribute, 'order') ?? [];
 1403 | 
 1404 |         if (is_string($defs)) {
 1405 |             $defs = [];
 1406 |         }
 1407 | 
 1408 |         if ($params) {
 1409 |             $this->applyAttributeCustomParams($defs, $params, $attribute);
 1410 |         }
 1411 | 
 1412 |         if (is_string($this->getAttributeParam($entity, $attribute, 'order'))) {
 1413 |             // @deprecated
 1414 | 
 1415 |             $part = $this->getAttributeParam($entity, $attribute, 'order');
 1416 | 
 1417 |             return str_replace('{direction}', $order, $part);
 1418 |         }
 1419 | 
 1420 |         if (!empty($defs['sql'])) {
 1421 |             // @deprecated
 1422 |             $part = $defs['sql'];
 1423 | 
 1424 |             return str_replace('{direction}', $order, $part);
 1425 |         }
 1426 | 
 1427 |         if (!empty($defs['order'])) {
 1428 |             if (!is_array($defs['order'])) {
 1429 |                 throw new LogicException("Bad custom order definition.");
 1430 |             }
 1431 | 
 1432 |             $modifiedOrder = [];
 1433 | 
 1434 |             foreach ($defs['order'] as $item) {
 1435 |                 if (!is_array($item) && !isset($item[0])) {
 1436 |                     throw new LogicException("Bad custom order definition.");
 1437 |                 }
 1438 | 
 1439 |                 $newItem = [
 1440 |                     $item[0],
 1441 |                 ];
 1442 | 
 1443 |                 if (isset($item[1]) && $item[1] === '{direction}') {
 1444 |                     $newItem[] = $order;
 1445 |                 }
 1446 | 
 1447 |                 $modifiedOrder[] = $newItem;
 1448 |             }
 1449 | 
 1450 |             /** @var string $part */
 1451 |             $part = $this->getOrderExpressionPart($entity, $modifiedOrder, null, $params, true);
 1452 | 
 1453 |             return $part;
 1454 |         }
 1455 | 
 1456 |         /** @noinspection PhpDeprecationInspection */
 1457 |         $part = $this->getFromAlias($params, $entity->getEntityType()) . '.' .
 1458 |             $this->toDb($this->sanitize($attribute));
 1459 | 
 1460 |         $part = $this->quoteColumn($part);
 1461 | 
 1462 |         $part .= ' ' . $order;
 1463 | 
 1464 |         return $part;
 1465 |     }
 1466 | 
 1467 |     /**
 1468 |      * @param array<string, mixed>|null $params
 1469 |      */
 1470 |     protected function getAttributeSql(
 1471 |         Entity $entity,
 1472 |         string $attribute,
 1473 |         string $type,
 1474 |         ?array &$params = null,
 1475 |         ?string $alias = null
 1476 |     ): string {
 1477 | 
 1478 |         $defs = $this->getAttributeParam($entity, $attribute, $type) ?? [];
 1479 | 
 1480 |         if (is_string($defs)) {
 1481 |             $defs = [];
 1482 |         }
 1483 | 
 1484 |         if ($params) {
 1485 |             $this->applyAttributeCustomParams($defs, $params, $attribute, $alias);
 1486 |         }
 1487 | 
 1488 |         if (is_string($this->getAttributeParam($entity, $attribute, $type))) {
 1489 |             return $this->getAttributeParam($entity, $attribute, $type);
 1490 |         }
 1491 | 
 1492 |         if (!empty($defs['sql'])) {
 1493 |             // @deprecated
 1494 |             $part = $defs['sql'];
 1495 | 
 1496 |             if ($alias) {
 1497 |                 $part = str_replace('{alias}', $alias, $part);
 1498 |             }
 1499 | 
 1500 |             return $part;
 1501 |         }
 1502 | 
 1503 |         if (!empty($defs['select'])) {
 1504 |             $expression = $defs['select'];
 1505 | 
 1506 |             $alias = $alias ?? $this->getFromAlias($params, $entity->getEntityType());
 1507 | 
 1508 |             $expression = str_replace('{alias}', $alias, $expression);
 1509 | 
 1510 |             $pair = $this->getSelectPartItemPair($entity, $params, $expression);
 1511 | 
 1512 |             if ($pair === null) {
 1513 |                 throw new LogicException("Could not handle 'select'.");
 1514 |             }
 1515 | 
 1516 |             return $pair[0];
 1517 |         }
 1518 | 
 1519 |         $fromAlias = $this->getFromAlias($params, $entity->getEntityType());
 1520 | 
 1521 |         /** @noinspection PhpDeprecationInspection */
 1522 |         $path = $fromAlias . '.' . $this->toDb($this->sanitize($attribute));
 1523 | 
 1524 |         return $this->quoteColumn($path);
 1525 |     }
      | ... lines 1526-2155 omitted ...
 2156 |     /**
 2157 |      * @param array<string, mixed>|null $params
 2158 |      * @param mixed $orderBy
 2159 |      * @param mixed $order
 2160 |      */
 2161 |     protected function getOrderExpressionPart(
 2162 |         Entity $entity,
 2163 |         $orderBy = null,
 2164 |         $order = null,
 2165 |         ?array &$params = null,
 2166 |         bool $noCustom = false
 2167 |     ): ?string {
 2168 | 
 2169 |         if (is_null($orderBy)) {
 2170 |             return null;
 2171 |         }
 2172 | 
 2173 |         if (is_array($orderBy)) {
 2174 |             $arr = [];
 2175 | 
 2176 |             foreach ($orderBy as $item) {
 2177 |                 if (is_array($item)) {
 2178 |                     $orderByInternal = $item[0];
 2179 |                     $orderInternal = null;
 2180 | 
 2181 |                     if (!empty($item[1])) {
 2182 |                         $orderInternal = $item[1];
 2183 |                     }
 2184 | 
 2185 |                     $arr[] = $this->getOrderExpressionPart(
 2186 |                         $entity,
 2187 |                         $orderByInternal,
 2188 |                         $orderInternal,
 2189 |                         $params,
 2190 |                         $noCustom
 2191 |                     );
 2192 |                 }
 2193 |             }
 2194 | 
 2195 |             return implode(", ", $arr);
 2196 |         }
 2197 | 
 2198 |         if (str_starts_with($orderBy, 'LIST:')) {
 2199 |             [, $field, $listString] = explode(':', $orderBy);
 2200 | 
 2201 |             $list = explode(',', $listString);
 2202 |             $list = array_map(fn($item) => str_replace('_COMMA_', ',', $item), $list);
 2203 |             $list = array_map(fn($item) => $this->quote($item), $list);
 2204 |             $list = array_reverse($list);
 2205 |             $listString = implode(', ', $list);
 2206 | 
 2207 |             $orderBy = "POSITION_IN_LIST:($field, $listString)";
 2208 |             $order = 'DESC';
 2209 |         }
 2210 | 
 2211 |         if (!is_null($order)) {
 2212 |             if (is_bool($order)) {
 2213 |                 $order = $order ? 'DESC' : 'ASC';
 2214 |             }
 2215 | 
 2216 |             $order = strtoupper($order);
 2217 | 
 2218 |             if (!in_array($order, ['ASC', 'DESC'])) {
 2219 |                 $order = 'ASC';
 2220 |             }
 2221 |         } else {
 2222 |             $order = 'ASC';
 2223 |         }
 2224 | 
 2225 |         if (is_integer($orderBy)) {
 2226 |             return "$orderBy " . $order;
 2227 |         }
 2228 | 
 2229 |         if (
 2230 |             !$noCustom &&
 2231 |             $entity->hasAttribute($orderBy) &&
 2232 |             $this->getAttributeParam($entity, $orderBy, 'order')
 2233 |         ) {
 2234 |             return $this->getAttributeOrderSql($entity, $orderBy, $params, $order);
 2235 |         }
 2236 | 
 2237 |         $fieldPath = $this->getAttributePathForOrderBy($entity, $orderBy, $params ?? []);
 2238 | 
 2239 |         if ($fieldPath === null || $fieldPath === '') {
 2240 |             throw new LogicException("Could not handle 'order' for '".$entity->getEntityType()."'.");
 2241 |         }
 2242 | 
 2243 |         return "$fieldPath " . $order;
 2244 |     }
 2245 | 
 2246 |     /**
 2247 |      * @param array<string, mixed>|null $params
 2248 |      * @param mixed $orderBy
 2249 |      * @param mixed $order
 2250 |      */
 2251 |     protected function getOrderPart(Entity $entity, $orderBy = null, $order = null, &$params = null): ?string
 2252 |     {
 2253 |         return $this->getOrderExpressionPart($entity, $orderBy, $order, $params);
 2254 |     }
 2255 | 
 2256 |     /**
 2257 |      * @param array<string, mixed> $params
 2258 |      */
 2259 |     protected function getAttributePathForOrderBy(Entity $entity, string $orderBy, array $params): ?string
 2260 |     {
 2261 |         if (Util::isComplexExpression($orderBy)) {
 2262 |             return $this->convertComplexExpression(
 2263 |                 $entity,
 2264 |                 $orderBy,
 2265 |                 false,
 2266 |                 $params
 2267 |             );
 2268 |         }
 2269 | 
 2270 |         return $this->getAttributePath($entity, $orderBy, $params);
 2271 |     }
 2272 | 
 2273 |     /**
 2274 |      * Quote a value (if needed).
 2275 |      * @param mixed $value
 2276 |      */
 2277 |     protected function quote($value): string
 2278 |     {
 2279 |         if (is_null($value)) {
 2280 |             return 'NULL';
 2281 |         }
 2282 | 
 2283 |         if (is_bool($value)) {
 2284 |             return $value ? '1' : '0';
 2285 |         }
 2286 | 
 2287 |         if (is_int($value)) {
 2288 |             return strval($value);
 2289 |         }
 2290 | 
 2291 |         if (is_float($value)) {
 2292 |             return strval($value);
 2293 |         }
 2294 | 
 2295 |         return $this->pdo->quote($value);
 2296 |     }
      | ... lines 2297-2367 omitted ...
 2368 |     /**
 2369 |      * @param array<string, mixed> $params
 2370 |      */
 2371 |     protected function getAttributePath(Entity $entity, string $attribute, array &$params): ?string
 2372 |     {
 2373 |         if (!$entity->hasAttribute($attribute)) {
 2374 |             return null;
 2375 |         }
 2376 | 
 2377 |         $entityType = $entity->getEntityType();
 2378 | 
 2379 |         $attributeType = $entity->getAttributeType($attribute);
 2380 | 
 2381 |         if ($this->getAttributeParam($entity, $attribute, 'source')) {
 2382 |             // For bc.
 2383 |             if ($this->getAttributeParam($entity, $attribute, 'source') !== 'db') {
 2384 |                 return null;
 2385 |             }
 2386 |         }
 2387 | 
 2388 |         if (
 2389 |             $this->getAttributeParam($entity, $attribute, AttributeParam::NOT_STORABLE) &&
 2390 |             $attributeType !== Entity::FOREIGN
 2391 |         ) {
 2392 |             return null;
 2393 |         }
 2394 | 
 2395 |         switch ($attributeType) {
 2396 |             case Entity::FOREIGN:
 2397 |                 $relationName = $this->getAttributeParam($entity, $attribute, AttributeParam::RELATION);
 2398 | 
 2399 |                 if (!$relationName) {
 2400 |                     return null;
 2401 |                 }
 2402 | 
 2403 |                 $foreign = $this->getAttributeParam($entity, $attribute, AttributeParam::FOREIGN);
 2404 | 
 2405 |                 if (is_array($foreign)) {
 2406 |                     $wsCount = 0;
 2407 | 
 2408 |                     foreach ($foreign as $i => $value) {
 2409 |                         if ($value == ' ') {
 2410 |                             $foreign[$i] = '\' \'';
 2411 | 
 2412 |                             $wsCount ++;
 2413 | 
 2414 |                             continue;
 2415 |                         }
 2416 | 
 2417 |                         $item =  $this->getAlias($entity, $relationName) . '.' . $this->toDb($value);
 2418 |                         $item = $this->quoteColumn($item);
 2419 | 
 2420 |                         $foreign[$i] = "COALESCE($item, '')";
 2421 |                     }
 2422 | 
 2423 |                     $path = 'TRIM(CONCAT(' . implode(', ', $foreign). '))';
 2424 | 
 2425 |                     if ($wsCount > 1) {
 2426 |                         $path = "REPLACE($path, '  ', ' ')";
 2427 |                     }
 2428 | 
 2429 |                     return "NULLIF($path, '')";
 2430 |                 }
 2431 | 
 2432 |                 $expression = $this->getAlias($entity, $relationName) . '.' . $foreign;
 2433 | 
 2434 |                 return $this->convertComplexExpression($entity, $expression, false, $params);
 2435 |         }
 2436 | 
 2437 |         $alias = $this->getFromAlias($params, $entityType);
 2438 | 
 2439 |         /** @noinspection PhpDeprecationInspection */
 2440 |         $path = $alias . '.' . $this->toDb($this->sanitize($attribute));
 2441 | 
 2442 |         return $this->quoteColumn($path);
 2443 |     }
 2444 | 
 2445 |     /**
 2446 |      * @param array<string, mixed> $params
 2447 |      * @param array<string|int, mixed> $whereClause
 2448 |      */
 2449 |     protected function getWherePart(
 2450 |         Entity $entity,
 2451 |         ?array $whereClause = null,
 2452 |         string $sqlOp = 'AND',
 2453 |         array &$params = [],
 2454 |         int $level = 0,
 2455 |         bool $noCustomWhere = false
 2456 |     ): string {
 2457 | 
 2458 |         $wherePartList = [];
 2459 | 
 2460 |         $whereClause = $whereClause ?? [];
 2461 | 
 2462 |         foreach ($whereClause as $field => $value) {
 2463 |             $partItem = $this->getWherePartItem($entity, $field, $value, $params, $level, $noCustomWhere);
 2464 | 
 2465 |             if ($partItem === null) {
 2466 |                 continue;
 2467 |             }
 2468 | 
 2469 |             $wherePartList[] = $partItem;
 2470 |         }
 2471 | 
 2472 |         return implode(" " . $sqlOp . " ", $wherePartList);
 2473 |     }
 2474 | 
 2475 |     /**
 2476 |      * @return array{string, string, string}
 2477 |      */
 2478 |     private function splitWhereLeftItem(string $item): array
 2479 |     {
 2480 |         if (preg_match('/^[a-z0-9]+$/i', $item)) {
 2481 |             return [$item, '=', '='];
 2482 |         }
 2483 | 
 2484 |         foreach ($this->comparisonOperators as $operator) {
 2485 |             $sqlOperator = $this->comparisonOperatorMap[$operator] ?? $operator;
 2486 | 
 2487 |             if (!str_ends_with($item, $operator)) {
 2488 |                 continue;
 2489 |             }
 2490 | 
 2491 |             $expression = trim(substr($item, 0, -strlen($operator)));
 2492 | 
 2493 |             return [$expression, $sqlOperator, $operator];
 2494 |         }
 2495 | 
 2496 |         return [$item, '=', '='];
 2497 |     }
 2498 | 
 2499 |     /**
 2500 |      * @param array<string, mixed> $params
 2501 |      */
 2502 |     protected function getWherePartItem(
 2503 |         Entity $entity,
 2504 |         mixed $leftKey,
 2505 |         mixed $value,
 2506 |         array &$params,
 2507 |         int $level,
 2508 |         bool $noCustomWhere = false
 2509 |     ): ?string {
 2510 | 
 2511 |         if (is_int($leftKey) && is_string($value)) {
 2512 |             return $this->convertComplexExpression($entity, $value, false, $params);
 2513 |         }
 2514 | 
 2515 |         $field = $leftKey;
 2516 | 
 2517 |         if (is_int($field)) {
 2518 |             $field = 'AND';
 2519 |         }
 2520 | 
 2521 |         if ($leftKey === 'NOT') {
 2522 |             $field = 'AND';
 2523 |         }
 2524 | 
 2525 |         if (in_array($field, self::SQL_OPERATORS)) {
 2526 |             $internalPart = $this->getWherePart($entity, $value, $field, $params, $level + 1);
 2527 | 
 2528 |             if (!$internalPart && $internalPart !== '0') {
 2529 |                 return null;
 2530 |             }
 2531 | 
 2532 |             if ($leftKey === 'NOT') {
 2533 |                 return "NOT (" . $internalPart . ")";
 2534 |             }
 2535 | 
 2536 |             return "(" . $internalPart . ")";
 2537 |         }
 2538 | 
 2539 |         if ($field === self::EXISTS_OPERATOR) {
 2540 |             if ($value instanceof Select) {
 2541 |                 $subQueryPart = $this->composeSelect($value);
 2542 |             } else if (is_array($value)) {
 2543 |                 $subQueryPart = $this->createSelectQueryInternal($value);
 2544 |             } else {
 2545 |                 throw new RuntimeException("Bad EXISTS usage in where-clause.");
 2546 |             }
 2547 | 
 2548 |             return "EXISTS ($subQueryPart)";
 2549 |         }
 2550 | 
 2551 |         $isComplex = false;
 2552 |         $isNotValue = false;
 2553 | 
 2554 |         if (str_ends_with($field, ':')) {
 2555 |             $field = substr($field, 0, strlen($field) - 1);
 2556 | 
 2557 |             $isNotValue = true;
 2558 |         }
 2559 | 
 2560 |         [$field, $operator, $operatorOrm] = $this->splitWhereLeftItem($field);
 2561 | 
 2562 |         $leftPart = null;
 2563 | 
 2564 |         if (Util::isComplexExpression($field)) {
 2565 |             $leftPart = $this->convertComplexExpression($entity, $field, false, $params);
 2566 | 
 2567 |             $isComplex = true;
 2568 |         }
 2569 | 
 2570 |         if (!$isComplex) {
 2571 |             if (!$entity->hasAttribute($field)) {
 2572 |                 return $this->quote(false);
 2573 |             }
 2574 | 
 2575 |             $operatorKey = $this->getWhereOperatorKey(
 2576 |                 $operator,
 2577 |                 $operatorOrm,
 2578 |                 $value,
 2579 |                 $entity->getAttributeType($field)
 2580 |             );
 2581 | 
 2582 |             if (
 2583 |                 !$noCustomWhere &&
 2584 |                 $this->getAttributeParam($entity, $field, 'where') &&
 2585 |                 isset($this->getAttributeParam($entity, $field, 'where')[$operatorKey])
 2586 |             ) {
 2587 |                 $whereDefs = $this->getAttributeParam($entity, $field, 'where')[$operatorKey];
 2588 | 
 2589 |                 return $this->getWherePartItemCustom($entity, $value, $whereDefs, $params, $level);
 2590 |             }
 2591 | 
 2592 |             $leftPart = $this->getWherePartItemAttributeLeftPart($entity, $field, $params);
 2593 |         }
 2594 | 
 2595 |         if ($leftPart === null) {
 2596 |             return $this->quote(false);
 2597 |         }
 2598 | 
 2599 |         if ($operatorOrm === '=s' || $operatorOrm === '!=s') {
 2600 |             if ($value instanceof Select) {
 2601 |                 $subSql = $this->composeSelect($value);
 2602 | 
 2603 |                 return "$leftPart $operator ($subSql)";
 2604 |             }
 2605 | 
 2606 |             if (!is_array($value)) {
 2607 |                 throw new RuntimeException("Bad `=s` operator usage, value must be sub-query.");
 2608 |             }
 2609 | 
 2610 |             $subQuerySelectParams = !empty($value['selectParams']) ?
 2611 |                 $value['selectParams'] :
 2612 |                 $value;
 2613 | 
 2614 |             if (
 2615 |                 !isset($subQuerySelectParams['from']) &&
 2616 |                 !isset($subQuerySelectParams['fromQuery'])
 2617 |             ) {
 2618 |                 // 'entityType' is for backward compatibility.
 2619 |                 $subQuerySelectParams['from'] = $value['entityType'] ?? $entity->getEntityType();
 2620 |             }
 2621 | 
 2622 |             if (!empty($value['withDeleted'])) {
 2623 |                 $subQuerySelectParams['withDeleted'] = true;
 2624 |             }
 2625 | 
 2626 |             $subSql = $this->createSelectQueryInternal($subQuerySelectParams);
 2627 | 
 2628 |             return "$leftPart $operator ($subSql)";
 2629 |         }
 2630 | 
 2631 |         if ($value instanceof Select) {
 2632 |             if ($operatorOrm === '*' || $operatorOrm === '!*') {
 2633 |                 throw new RuntimeException("LIKE operator is not compatible with sub-query.");
 2634 |             }
 2635 | 
 2636 |             $subQueryPart = $this->composeSelect($value);
 2637 | 
 2638 |             return "$leftPart $operator ($subQueryPart)";
 2639 |         }
 2640 | 
 2641 |         if (str_ends_with($operatorOrm, 'any') || str_ends_with($operatorOrm, 'all')) {
 2642 |             throw new RuntimeException("ANY/ALL operators can be used only with sub-query.");
 2643 |         }
 2644 | 
 2645 |         if ($value instanceof Expression) {
 2646 |             $isNotValue = true;
 2647 | 
 2648 |             $value = $value->getValue();
 2649 |         }
 2650 | 
 2651 |         if (is_array($value)) {
 2652 |             $valuePartList = $value;
 2653 | 
 2654 |             foreach ($valuePartList as $k => $v) {
 2655 |                 $valuePartList[$k] = $this->quote($v);
 2656 |             }
 2657 | 
 2658 |             $negatingPart = '';
 2659 |             $emptyValuePart = $this->quote(false);
 2660 | 
 2661 |             if ($operator === '<>') {
 2662 |                 $negatingPart = 'NOT ';
 2663 |                 $emptyValuePart = $this->quote(true);
 2664 |             }
 2665 | 
 2666 |             if ($valuePartList === []) {
 2667 |                 return $emptyValuePart;
 2668 |             }
 2669 | 
 2670 |             $valuesPart = implode(',', $valuePartList);
 2671 | 
 2672 |             return "$leftPart {$negatingPart}IN ($valuesPart)";
 2673 |         }
 2674 | 
 2675 |         if ($isNotValue) {
 2676 |             if (is_null($value)) {
 2677 |                 return $leftPart;
 2678 |             }
 2679 | 
 2680 |             $expressionSql = $this->convertComplexExpression($entity, $value, false, $params);
 2681 | 
 2682 |             return "$leftPart $operator $expressionSql";
 2683 |         }
 2684 | 
 2685 |         if (is_null($value)) {
 2686 |             if ($operator === '=') {
 2687 |                 return "$leftPart IS NULL";
 2688 |             }
 2689 | 
 2690 |             if ($operator === '<>') {
 2691 |                 return "$leftPart IS NOT NULL";
 2692 |             }
 2693 | 
 2694 |             return $this->quote(false);
 2695 |         }
 2696 | 
 2697 |         $valuePart = $this->quote($value);
 2698 | 
 2699 |         return "$leftPart $operator $valuePart";
 2700 |     }
 2701 | 
 2702 |     /**
 2703 |      * @param array<string, mixed> $params
 2704 |      */
 2705 |     private function getWherePartItemAttributeLeftPart(Entity $entity, string $attribute, array &$params): ?string
 2706 |     {
 2707 |         $attributeType = $entity->getAttributeType($attribute);
 2708 |         $entityType = $entity->getEntityType();
 2709 | 
 2710 |         if ($attributeType === Entity::FOREIGN) {
 2711 |             // @todo Add a test.
 2712 |             $relationName = $this->getAttributeParam($entity, $attribute, AttributeParam::RELATION);
 2713 |             $foreign = $this->getAttributeParam($entity, $attribute, AttributeParam::FOREIGN);
 2714 | 
 2715 |             if (!$relationName) {
 2716 |                 throw new RuntimeException("No 'relation' param for field $entityType.$attribute.");
 2717 |             }
 2718 | 
 2719 |             if (!$foreign) {
 2720 |                 throw new RuntimeException("No 'foreign' param for field $entityType.$attribute.");
 2721 |             }
 2722 | 
 2723 |             if (!$entity->hasRelation($relationName)) {
 2724 |                 throw new RuntimeException("No relation '$relationName' for field $entityType.$attribute.");
 2725 |             }
 2726 | 
 2727 |             $alias = $this->getAlias($entity, $relationName);
 2728 | 
 2729 |             if (!$alias) {
 2730 |                 throw new RuntimeException("Could not get alias for $entityType.$relationName.");
 2731 |             }
 2732 | 
 2733 |             if (is_array($foreign)) {
 2734 |                 return $this->getAttributePath($entity, $attribute, $params);
 2735 |             }
 2736 | 
 2737 |             return $this->convertComplexExpression($entity, "$alias.$foreign", false, $params);
 2738 |         }
 2739 | 
 2740 |         $fromAlias = $this->getFromAlias($params, $entity->getEntityType());
 2741 |         /** @noinspection PhpDeprecationInspection */
 2742 |         $column = $fromAlias . '.' . $this->toDb($this->sanitize($attribute));
 2743 | 
 2744 |         return $this->quoteColumn($column);
 2745 |     }
 2746 | 
 2747 |     private function getWhereOperatorKey(
 2748 |         string $operator,
 2749 |         string $operatorOrm,
 2750 |         mixed $value,
 2751 |         ?string $attributeType
 2752 |     ): string {
 2753 | 
 2754 |         $operatorKey = $operator;
 2755 | 
 2756 |         if ($operatorOrm === '*') {
 2757 |             $operatorKey = 'LIKE';
 2758 |         } else if ($operatorOrm === '!*') {
 2759 |             $operatorKey = 'NOT LIKE';
 2760 |         }
 2761 | 
 2762 |         if (
 2763 |             is_bool($value) &&
 2764 |             in_array($operator, ['=', '<>']) &&
 2765 |             $attributeType == Entity::BOOL
 2766 |         ) {
 2767 |             if ($value) {
 2768 |                 $operatorKey = $operator === '=' ?
 2769 |                     '= TRUE' : '= FALSE';
 2770 |             } else {
 2771 |                 $operatorKey = $operator === '=' ?
 2772 |                     '= FALSE' : '= TRUE';
 2773 |             }
 2774 |         } else if (is_array($value)) {
 2775 |             if ($operator == '=') {
 2776 |                 $operatorKey = 'IN';
 2777 |             } else if ($operator == '<>') {
 2778 |                 $operatorKey = 'NOT IN';
 2779 |             }
 2780 |         } else if (is_null($value)) {
 2781 |             if ($operator == '=') {
 2782 |                 $operatorKey = 'IS NULL';
 2783 |             } else if ($operator == '<>') {
 2784 |                 $operatorKey = 'IS NOT NULL';
 2785 |             }
 2786 |         }
 2787 | 
 2788 |         return $operatorKey;
 2789 |     }
 2790 | 
 2791 |     /**
 2792 |      * @param array<string, mixed>|string $whereDefs
 2793 |      * @param array<string, mixed> $params
 2794 |      */
 2795 |     protected function getWherePartItemCustom(
 2796 |         Entity $entity,
 2797 |         mixed $value,
 2798 |         array|string $whereDefs,
 2799 |         array &$params,
 2800 |         int $level
 2801 |     ): string {
 2802 | 
 2803 |         $whereSqlPart = '';
 2804 |         $whereClause = null;
 2805 | 
 2806 |         if (is_string($whereDefs)) {
 2807 |             $whereSqlPart = $whereDefs;
 2808 |             $whereDefs = [];
 2809 |         } else if (!empty($whereDefs['sql'])) {
 2810 |             $whereSqlPart = $whereDefs['sql'];
 2811 |         } else if (!empty($whereDefs['whereClause'])) {
 2812 |             $whereClause = $this->applyValueToCustomWhereClause($whereDefs['whereClause'], $value);
 2813 |         } else {
 2814 |             return $this->quote(false);
 2815 |         }
 2816 | 
 2817 |         $leftJoins = $whereDefs['leftJoins'] ?? [];
 2818 |         $joins = $whereDefs['joins'] ?? [];
 2819 | 
 2820 |         foreach ($leftJoins as $j) {
 2821 |             $jAlias = $this->obtainJoinAlias($j);
 2822 | 
 2823 |             foreach ($params['leftJoins'] as $jE) {
 2824 |                 $jEAlias = $this->obtainJoinAlias($jE);
 2825 | 
 2826 |                 if ($jEAlias === $jAlias) {
 2827 |                     continue 2;
 2828 |                 }
 2829 |             }
 2830 | 
 2831 |             $params['leftJoins'][] = $j;
 2832 |         }
 2833 | 
 2834 |         foreach ($joins as $j) {
 2835 |             $jAlias = $this->obtainJoinAlias($j);
 2836 | 
 2837 |             foreach ($params['joins'] as $jE) {
 2838 |                 $jEAlias = $this->obtainJoinAlias($jE);
 2839 | 
 2840 |                 if ($jEAlias === $jAlias) {
 2841 |                     continue 2;
 2842 |                 }
 2843 |             }
 2844 | 
 2845 |             $params['joins'][] = $j;
 2846 |         }
 2847 | 
 2848 |         if (!empty($whereDefs['customJoin'])) {
 2849 |             // For bc.
 2850 |             $params['customJoin'] .= ' ' . $whereDefs['customJoin'];
 2851 |         }
 2852 | 
 2853 |         if (!empty($whereDefs['distinct'])) {
 2854 |             $params['distinct'] = true;
 2855 |         }
 2856 | 
 2857 |         if ($whereClause) {
 2858 |             return
 2859 |                 "(" .
 2860 |                 $this->getWherePart($entity, $whereClause, 'AND', $params, $level, true) .
 2861 |                 ")";
 2862 |         }
 2863 | 
 2864 |         return str_replace('{value}', $this->stringifyValue($value), $whereSqlPart);
 2865 |     }
 2866 | 
 2867 |     /**
 2868 |      * @param array<string|int, mixed> $whereClause
 2869 |      * @return array<string|int, mixed>
 2870 |      */
 2871 |     protected function applyValueToCustomWhereClause(array $whereClause, mixed $value): array
 2872 |     {
 2873 |         $modified = [];
 2874 | 
 2875 |         foreach ($whereClause as $left => $right) {
 2876 |             if ($right === '{value}') {
 2877 |                 $right = $value;
 2878 |             } else if (is_string($right)) {
 2879 |                 if (!is_array($value)) {
 2880 |                     $right = str_replace('{value}', (string) $value, $right);
 2881 |                 }
 2882 |             } else if (is_array($right)) {
 2883 |                 $right = $this->applyValueToCustomWhereClause($right, $value);
 2884 |             }
 2885 | 
 2886 |             if (is_string($left) && str_ends_with($left, ':') && str_contains($left, '{value}')) {
 2887 |                 $left = str_replace('{value}', Expression\Util::stringifyArgument($value), $left);
 2888 |             }
 2889 | 
 2890 |             $modified[$left] = $right;
 2891 |         }
 2892 | 
 2893 |         return $modified;
 2894 |     }
      | ... lines 2895-2918 omitted ...
 2919 |     /**
 2920 |      * @param mixed $value
 2921 |      */
 2922 |     protected function stringifyValue($value): string
 2923 |     {
 2924 |         if (is_array($value)) {
 2925 |             $arr = [];
 2926 | 
 2927 |             foreach ($value as $v) {
 2928 |                 $arr[] = $this->quote($v);
 2929 |             }
 2930 | 
 2931 |             $stringValue = '(' . implode(', ', $arr) . ')';
 2932 |         } else {
 2933 |             $stringValue = $this->quote($value);
 2934 |         }
 2935 | 
 2936 |         return $stringValue;
 2937 |     }
 2938 | 
 2939 |     /**
 2940 |      * Sanitize a string.
 2941 |      * @todo Make protected in v10.0.
 2942 |      * @deprecated As of v6.0. Not to be used outside.
 2943 |      */
 2944 |     public function sanitize(string $string): string
 2945 |     {
 2946 |         return preg_replace('/[^A-Za-z0-9_]+/', '', $string) ?? '';
 2947 |     }
 2948 | 
 2949 |     /**
 2950 |      * Sanitize an alias for a SELECT statement.
 2951 |      * @todo Make protected in v10.0.
 2952 |      * @deprecated As of v6.0. Not to be used outside.
 2953 |      */
 2954 |     public function sanitizeSelectAlias(string $string): string
 2955 |     {
 2956 |         $string = preg_replace('/[^A-Za-z\r\n0-9_:\'" .,\-()]+/', '', $string) ?? '';
 2957 | 
 2958 |         if (strlen($string) > $this->aliasMaxLength) {
 2959 |             $string = substr($string, 0, $this->aliasMaxLength);
 2960 |         }
 2961 | 
 2962 |         return $string;
 2963 |     }
      | ... lines 2964-3435 omitted ...
 3436 |     /**
 3437 |      * @param string[]|null $indexKeyList
 3438 |      */
 3439 |     protected function composeSelectQuery(
 3440 |         ?string $from,
 3441 |         string $select,
 3442 |         ?string $alias = null,
 3443 |         ?string $joins = null,
 3444 |         ?string $where = null,
 3445 |         ?string $order = null,
 3446 |         ?int $offset = null,
 3447 |         ?int $limit = null,
 3448 |         bool $distinct = false,
 3449 |         ?string $groupBy = null,
 3450 |         ?string $having = null,
 3451 |         ?array $indexKeyList = null,
 3452 |         ?string $tailPart = null
 3453 |     ): string {
 3454 | 
 3455 |         $sql = "SELECT";
 3456 | 
 3457 |         if (!empty($distinct) && empty($groupBy)) {
 3458 |             $sql .= " DISTINCT";
 3459 |         }
 3460 | 
 3461 |         $sql .= " $select";
 3462 | 
 3463 |         if ($from) {
 3464 |             $sql .= " FROM $from";
 3465 |         }
 3466 | 
 3467 |         if ($alias) {
 3468 |             $sql .= " AS " . $this->quoteIdentifier($alias);
 3469 |         }
 3470 | 
 3471 |         if ($this->indexHints && !empty($indexKeyList)) {
 3472 |             foreach ($indexKeyList as $index) {
 3473 |                 $sql .= " USE INDEX (" . $this->quoteIdentifier($this->sanitizeIndexName($index)) . ")";
 3474 |             }
 3475 |         }
 3476 | 
 3477 |         if (!empty($joins)) {
 3478 |             $sql .= " $joins";
 3479 |         }
 3480 | 
 3481 |         if ($where !== null && $where !== '') {
 3482 |             $sql .= " WHERE $where";
 3483 |         }
 3484 | 
 3485 |         if (!empty($groupBy)) {
 3486 |             $sql .= " GROUP BY $groupBy";
 3487 |         }
 3488 | 
 3489 |         if ($having !== null && $having !== '') {
 3490 |             $sql .= " HAVING $having";
 3491 |         }
 3492 | 
 3493 |         if (!empty($order)) {
 3494 |             $sql .= " ORDER BY $order";
 3495 |         }
 3496 | 
 3497 |         if (is_null($offset) && !is_null($limit)) {
 3498 |             $offset = 0;
 3499 |         }
 3500 | 
 3501 |         $sql = $this->limit($sql, $offset, $limit);
 3502 | 
 3503 |         if ($tailPart) {
 3504 |             $sql .= " " . $tailPart;
 3505 |         }
 3506 | 
 3507 |         return $sql;
 3508 |     }
      | ... lines 3509-3743 omitted ...
===== END FILE: application/Espo/ORM/QueryComposer/BaseQueryComposer.php =====

===== FILE: application/Espo/Controllers/Stream.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Controllers;
   31 | 
   32 | use Espo\Core\Exceptions\BadRequest;
   33 | 
   34 | use Espo\Core\Api\Request;
   35 | use Espo\Core\Exceptions\Forbidden;
   36 | use Espo\Core\Exceptions\NotFound;
   37 | use Espo\Core\Field\DateTime;
   38 | use Espo\Core\Name\Field;
   39 | use Espo\Core\Record\SearchParamsFetcher;
   40 | 
   41 | use Espo\Core\Select\SearchParams;
   42 | use Espo\Core\Select\Where\Item as WhereItem;
   43 | use Espo\Entities\User as UserEntity;
   44 | use Espo\Tools\Stream\RecordService;
   45 | 
   46 | use Espo\Tools\Stream\UserRecordService;
   47 | use Espo\Tools\UserReaction\ReactionStreamService;
   48 | use stdClass;
   49 | 
   50 | class Stream
   51 | {
   52 |     public static string $defaultAction = 'list';
   53 | 
   54 |     public function __construct(
   55 |         private RecordService $service,
   56 |         private UserRecordService $userRecordService,
   57 |         private SearchParamsFetcher $searchParamsFetcher,
   58 |         private ReactionStreamService $reactionStreamService,
   59 |     ) {}
   60 | 
   61 |     /**
   62 |      * @throws BadRequest
   63 |      * @throws Forbidden
   64 |      * @throws NotFound
   65 |      */
   66 |     public function getActionList(Request $request): stdClass
   67 |     {
   68 |         $id = $request->getRouteParam('id');
   69 |         $scope = $request->getRouteParam('scope');
   70 | 
   71 |         if ($scope === null) {
   72 |             throw new BadRequest();
   73 |         }
   74 | 
   75 |         $searchParams = $this->fetchSearchParams($request);
   76 | 
   77 |         if ($scope === UserEntity::ENTITY_TYPE) {
   78 |             $collection = $this->userRecordService->find($id, $searchParams);
   79 | 
   80 |             $reactionsCheckDate = DateTime::createNow();
   81 | 
   82 |             return (object) [
   83 |                 'total' => $collection->getTotal(),
   84 |                 'list' => $collection->getValueMapList(),
   85 |                 'reactionsCheckDate' => $reactionsCheckDate->toString(),
   86 |                 'updatedReactions' => $this->getReactionUpdates($request, $id),
   87 |             ];
   88 |         }
   89 | 
   90 |         if ($id === null) {
   91 |             throw new BadRequest();
   92 |         }
   93 | 
   94 |         $collection = $this->service->find($scope, $id, $searchParams);
   95 |         $pinnedCollection = $this->service->getPinned($scope, $id);
   96 | 
   97 |         return (object) [
   98 |             'total' => $collection->getTotal(),
   99 |             'list' => $collection->getValueMapList(),
  100 |             'pinnedList' => $pinnedCollection->getValueMapList(),
  101 |         ];
  102 |     }
  103 | 
  104 |     /**
  105 |      * @throws BadRequest
  106 |      * @throws Forbidden
  107 |      * @throws NotFound
  108 |      */
  109 |     public function getActionListPosts(Request $request): stdClass
  110 |     {
  111 |         $id = $request->getRouteParam('id');
  112 |         $scope = $request->getRouteParam('scope');
  113 | 
  114 |         if ($scope === null) {
  115 |             throw new BadRequest();
  116 |         }
  117 | 
  118 |         if ($id === null && $scope !== UserEntity::ENTITY_TYPE) {
  119 |             throw new BadRequest("No ID.");
  120 |         }
  121 | 
  122 |         $searchParams = $this->fetchSearchParams($request)
  123 |             ->withPrimaryFilter('posts');
  124 | 
  125 |         $result = $scope === UserEntity::ENTITY_TYPE ?
  126 |             $this->userRecordService->find($id, $searchParams) :
  127 |             $this->service->find($scope, $id ?? '', $searchParams);
  128 | 
  129 |         return (object) [
  130 |             'total' => $result->getTotal(),
  131 |             'list' => $result->getValueMapList(),
  132 |         ];
  133 |     }
  134 | 
  135 |     /**
  136 |      * @throws BadRequest
  137 |      * @throws Forbidden
  138 |      * @throws NotFound
  139 |      */
  140 |     public function getActionListUpdates(Request $request): stdClass
  141 |     {
  142 |         $id = $request->getRouteParam('id');
  143 |         $scope = $request->getRouteParam('scope');
  144 | 
  145 |         if ($scope === null || $id === null) {
  146 |             throw new BadRequest();
  147 |         }
  148 | 
  149 |         $searchParams = $this->fetchSearchParams($request);
  150 | 
  151 |         $result = $this->service->findUpdates($scope, $id, $searchParams);
  152 | 
  153 |         return (object) [
  154 |             'total' => $result->getTotal(),
  155 |             'list' => $result->getValueMapList(),
  156 |         ];
  157 |     }
  158 | 
  159 |     /**
  160 |      * @throws BadRequest
  161 |      * @throws Forbidden
  162 |      */
  163 |     private function fetchSearchParams(Request $request): SearchParams
  164 |     {
  165 |         $searchParams = $this->searchParamsFetcher->fetch($request);
  166 | 
  167 |         $after = $request->getQueryParam('after');
  168 |         $filter = $request->getQueryParam('filter');
  169 | 
  170 |         if ($after) {
  171 |             $searchParams = $searchParams
  172 |                 ->withWhereAdded(
  173 |                     WhereItem
  174 |                         ::createBuilder()
  175 |                         ->setAttribute(Field::CREATED_AT)
  176 |                         ->setType(WhereItem\Type::AFTER)
  177 |                         ->setValue($after)
  178 |                         ->build()
  179 |                 );
  180 |         }
  181 | 
  182 |         if ($filter) {
  183 |             $searchParams = $searchParams->withPrimaryFilter($filter);
  184 |         }
  185 | 
  186 |         if ($request->getQueryParam('skipOwn') === 'true') {
  187 |             $searchParams = $searchParams->withBoolFilterAdded('skipOwn');
  188 |         }
  189 | 
  190 |         $beforeNumber = $request->getQueryParam('beforeNumber');
  191 | 
  192 |         if ($beforeNumber) {
  193 |             $searchParams = $searchParams
  194 |                 ->withWhereAdded(
  195 |                     WhereItem
  196 |                         ::createBuilder()
  197 |                         ->setAttribute('number')
  198 |                         ->setType(WhereItem\Type::LESS_THAN)
  199 |                         ->setValue($beforeNumber)
  200 |                         ->build()
  201 |                 );
  202 |         }
  203 | 
  204 |         return $searchParams;
  205 |     }
  206 | 
  207 |     /**
  208 |      * @throws BadRequest
  209 |      * @throws Forbidden
  210 |      * @throws NotFound
  211 |      * @return stdClass[]
  212 |      */
  213 |     private function getReactionUpdates(Request $request, ?string $id): array
  214 |     {
  215 |         $reactionsAfter = $request->getQueryParam('reactionsAfter');
  216 |         $noteIds = explode(',', $request->getQueryParam('reactionsCheckNoteIds') ?? '');
  217 | 
  218 |         if (!$reactionsAfter || !$noteIds) {
  219 |             return [];
  220 |         }
  221 | 
  222 |         return $this->reactionStreamService->getReactionUpdates(DateTime::fromString($reactionsAfter), $noteIds, $id);
  223 |     }
  224 | }
===== END FILE: application/Espo/Controllers/Stream.php =====

===== FILE: application/Espo/Tools/EmailTemplate/Processor.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Tools\EmailTemplate;
   31 | 
   32 | use Espo\Core\Templates\Entities\Person as PersonTemplate;
   33 | use Espo\Modules\Crm\Entities\Account;
   34 | use Espo\Modules\Crm\Entities\Contact;
   35 | use Espo\Modules\Crm\Entities\Lead;
   36 | use Espo\ORM\EntityManager;
   37 | use Espo\ORM\Entity;
   38 | use Espo\Core\AclManager;
   39 | use Espo\Core\Record\ServiceContainer;
   40 | use Espo\Core\Utils\Config;
   41 | use Espo\Core\FileStorage\Manager as FileStorageManager;
   42 | use Espo\Core\Entities\Person;
   43 | use Espo\Core\Htmlizer\HtmlizerFactory as HtmlizerFactory;
   44 | use Espo\Core\Htmlizer\Htmlizer;
   45 | use Espo\Core\Acl\GlobalRestriction;
   46 | use Espo\Entities\EmailTemplate;
   47 | use Espo\Entities\User;
   48 | use Espo\Entities\Attachment;
   49 | use Espo\Entities\EmailAddress;
   50 | use Espo\Repositories\EmailAddress as EmailAddressRepository;
   51 | 
   52 | use Exception;
   53 | 
   54 | class Processor
   55 | {
   56 |     private const KEY_PARENT = 'Parent';
   57 | 
   58 |     public function __construct(
   59 |         private Formatter $formatter,
   60 |         private EntityManager $entityManager,
   61 |         private AclManager $aclManager,
   62 |         private ServiceContainer $recordServiceContainer,
   63 |         private Config $config,
   64 |         private FileStorageManager $fileStorageManager,
   65 |         private User $user,
   66 |         private HtmlizerFactory $htmlizerFactory,
   67 |         private PlaceholdersProvider $placeholdersProvider
   68 |     ) {}
   69 | 
   70 |     public function process(EmailTemplate $template, Params $params, Data $data): Result
   71 |     {
   72 |         $entityHash = $data->getEntityHash();
   73 | 
   74 |         $user = $data->getUser() ?? $this->user;
   75 | 
   76 |         if (!isset($entityHash[User::ENTITY_TYPE])) {
   77 |             $entityHash[User::ENTITY_TYPE] = $user;
   78 |         }
   79 | 
   80 |         $foundByAddressEntity = null;
   81 | 
   82 |         if ($data->getEmailAddress()) {
   83 |             $foundByAddressEntity = $this->getEmailAddressRepository()
   84 |                 ->getEntityByAddress(
   85 |                     $data->getEmailAddress(),
   86 |                     null,
   87 |                     [
   88 |                         Contact::ENTITY_TYPE,
   89 |                         Lead::ENTITY_TYPE,
   90 |                         Account::ENTITY_TYPE,
   91 |                         User::ENTITY_TYPE,
   92 |                     ]
   93 |                 );
   94 |         }
   95 | 
   96 |         if ($foundByAddressEntity) {
   97 |             if ($foundByAddressEntity instanceof Person) {
   98 |                 $entityHash[PersonTemplate::TEMPLATE_TYPE] = $foundByAddressEntity;
   99 |             }
  100 | 
  101 |             if (!isset($entityHash[$foundByAddressEntity->getEntityType()])) {
  102 |                 $entityHash[$foundByAddressEntity->getEntityType()] = $foundByAddressEntity;
  103 |             }
  104 |         }
  105 | 
  106 |         if (
  107 |             !$data->getParent() &&
  108 |             $data->getParentId() &&
  109 |             $data->getParentType()
  110 |         ) {
  111 |             $parent = $this->entityManager->getEntityById($data->getParentType(), $data->getParentId());
  112 | 
  113 |             if ($parent) {
  114 |                 $service = $this->recordServiceContainer->get($data->getParentType());
  115 | 
  116 |                 $service->loadAdditionalFields($parent);
  117 | 
  118 |                 if (
  119 |                     $params->applyAcl() &&
  120 |                     !$this->aclManager->checkEntityRead($this->user, $parent)
  121 |                 ) {
  122 |                     $parent = null;
  123 |                 }
  124 | 
  125 |                 $data = $data->withParent($parent);
  126 |             }
  127 |         }
  128 | 
  129 |         if ($data->getParent()) {
  130 |             $parent = $data->getParent();
  131 | 
  132 |             $entityHash[$parent->getEntityType()] = $parent;
  133 |             $entityHash[self::KEY_PARENT] = $parent;
  134 | 
  135 |             if (
  136 |                 !isset($entityHash[PersonTemplate::TEMPLATE_TYPE]) &&
  137 |                 $parent instanceof Person
  138 |             ) {
  139 |                 $entityHash[PersonTemplate::TEMPLATE_TYPE] = $parent;
  140 |             }
  141 |         }
  142 | 
  143 |         if ($data->getRelatedId() && $data->getRelatedType()) {
  144 |             $related = $this->entityManager->getEntityById($data->getRelatedType(), $data->getRelatedId());
  145 | 
  146 |             if (
  147 |                 $related &&
  148 |                 $params->applyAcl() &&
  149 |                 !$this->aclManager->checkEntityRead($this->user, $related)
  150 |             ) {
  151 |                 $related = null;
  152 |             }
  153 | 
  154 |             if ($related) {
  155 |                 $entityHash[$related->getEntityType()] = $related;
  156 |             }
  157 |         }
  158 | 
  159 |         $subject = $template->getSubject() ?? '';
  160 |         $body = $template->getBody() ?? '';
  161 | 
  162 |         $parent = $entityHash[self::KEY_PARENT] ?? null;
  163 | 
  164 |         if ($parent && !$this->config->get('emailTemplateHtmlizerDisabled')) {
  165 |             $handlebarsInSubject = str_contains($subject, '{{') && str_contains($subject, '}}');
  166 |             $handlebarsInBody = str_contains($body, '{{') && str_contains($body, '}}');
  167 | 
  168 |             if ($handlebarsInSubject || $handlebarsInBody) {
  169 |                 $htmlizer = $this->createHtmlizer($params, $user);
  170 | 
  171 |                 if ($handlebarsInSubject) {
  172 |                     $subject = $htmlizer->render($parent, $subject);
  173 |                 }
  174 | 
  175 |                 if ($handlebarsInBody) {
  176 |                     $body = $htmlizer->render($parent, $body, null, null, false, true);
  177 |                 }
  178 |             }
  179 |         }
  180 | 
  181 |         foreach ($entityHash as $type => $entity) {
  182 |             $subject = $this->processText(
  183 |                 $type,
  184 |                 $entity,
  185 |                 $subject,
  186 |                 $user,
  187 |                 false,
  188 |                 null,
  189 |                 !$params->applyAcl(),
  190 |                 $template->isHtml()
  191 |             );
  192 |         }
  193 | 
  194 |         foreach ($entityHash as $type => $entity) {
  195 |             $body = $this->processText(
  196 |                 $type,
  197 |                 $entity,
  198 |                 $body,
  199 |                 $user,
  200 |                 false,
  201 |                 null,
  202 |                 !$params->applyAcl(),
  203 |                 $template->isHtml()
  204 |             );
  205 |         }
  206 | 
  207 |         $subject = $this->processPlaceholders($subject, $data);
  208 |         $body = $this->processPlaceholders($body, $data);
  209 | 
  210 |         $attachmentList = $params->copyAttachments() ?
  211 |             $this->copyAttachments($template) :
  212 |             [];
  213 | 
  214 |         return new Result(
  215 |             $subject,
  216 |             $body,
  217 |             $template->isHtml(),
  218 |             $attachmentList
  219 |         );
  220 |     }
  221 | 
  222 |     private function processPlaceholders(string $text, Data $data): string
  223 |     {
  224 |         foreach ($this->placeholdersProvider->get() as [$key, $placeholder]) {
  225 |             $value = $placeholder->get($data);
  226 | 
  227 |             $text = str_replace('{' . $key . '}', $value, $text);
  228 |         }
  229 | 
  230 |         return $text;
  231 |     }
  232 | 
  233 |     private function processText(
  234 |         string $type,
  235 |         Entity $entity,
  236 |         string $text,
  237 |         User $user,
  238 |         bool $skipLinks = false,
  239 |         ?string $prefixLink = null,
  240 |         bool $skipAcl = false,
  241 |         bool $isHtml = true
  242 |     ): string {
  243 | 
  244 |         $attributeList = $entity->getAttributeList();
  245 | 
  246 |         $forbiddenAttributeList = [];
  247 | 
  248 |         if (!$skipAcl) {
  249 |             $forbiddenAttributeList = array_merge(
  250 |                 $this->aclManager->getScopeForbiddenAttributeList($user, $entity->getEntityType()),
  251 |                 $this->aclManager->getScopeRestrictedAttributeList(
  252 |                     $entity->getEntityType(),
  253 |                     [
  254 |                         GlobalRestriction::TYPE_FORBIDDEN,
  255 |                         GlobalRestriction::TYPE_INTERNAL,
  256 |                         GlobalRestriction::TYPE_ONLY_ADMIN,
  257 |                     ]
  258 |                 )
  259 |             );
  260 |         }
  261 | 
  262 |         foreach ($attributeList as $attribute) {
  263 |             if (in_array($attribute, $forbiddenAttributeList)) {
  264 |                 continue;
  265 |             }
  266 | 
  267 |             if (is_object($entity->get($attribute))) {
  268 |                 continue;
  269 |             }
  270 | 
  271 |             if (!$entity->getAttributeType($attribute)) {
  272 |                 continue;
  273 |             }
  274 | 
  275 |             $value = $this->formatter->formatAttributeValue($entity, $attribute, !$isHtml);
  276 | 
  277 |             if (is_null($value)) {
  278 |                 continue;
  279 |             }
  280 | 
  281 |             $variableName = $attribute;
  282 | 
  283 |             if (!is_null($prefixLink)) {
  284 |                 $variableName = $prefixLink . '.' . $attribute;
  285 |             }
  286 | 
  287 |             $text = str_replace('{' . $type . '.' . $variableName . '}', $value, $text);
  288 |         }
  289 | 
  290 |         if (!$skipLinks && $entity->hasId()) {
  291 |             $text = $this->processLinks(
  292 |                 $type,
  293 |                 $entity,
  294 |                 $text,
  295 |                 $user,
  296 |                 $skipAcl,
  297 |                 $isHtml
  298 |             );
  299 |         }
  300 | 
  301 |         return $text;
  302 |     }
  303 | 
  304 |     private function processLinks(
  305 |         string $type,
  306 |         Entity $entity,
  307 |         string $text,
  308 |         User $user,
  309 |         bool $skipAcl,
  310 |         bool $isHtml
  311 |     ): string {
  312 | 
  313 |         $forbiddenLinkList = $skipAcl ?
  314 |             $this->aclManager->getScopeRestrictedLinkList(
  315 |                 $entity->getEntityType(),
  316 |                 [
  317 |                     GlobalRestriction::TYPE_FORBIDDEN,
  318 |                     GlobalRestriction::TYPE_INTERNAL,
  319 |                     GlobalRestriction::TYPE_ONLY_ADMIN,
  320 |                 ]
  321 |             ) :
  322 |             [];
  323 | 
  324 |         foreach ($entity->getRelationList() as $relation) {
  325 |             if (in_array($relation, $forbiddenLinkList)) {
  326 |                 continue;
  327 |             }
  328 | 
  329 |             $relationType = $entity->getRelationType($relation);
  330 | 
  331 |             $relationTypeIsOk =
  332 |                 $relationType === Entity::BELONGS_TO ||
  333 |                 $relationType === Entity::BELONGS_TO_PARENT;
  334 | 
  335 |             if (!$relationTypeIsOk) {
  336 |                 continue;
  337 |             }
  338 | 
  339 |             $relatedEntity = $this->entityManager
  340 |                 ->getRDBRepository($entity->getEntityType())
  341 |                 ->getRelation($entity, $relation)
  342 |                 ->findOne();
  343 | 
  344 |             if (!$relatedEntity) {
  345 |                 continue;
  346 |             }
  347 | 
  348 |             try {
  349 |                 $hasAccess = $this->aclManager->checkEntityRead($user, $relatedEntity);
  350 |             } catch (Exception) {
  351 |                 continue;
  352 |             }
  353 | 
  354 |             if (!$hasAccess) {
  355 |                 continue;
  356 |             }
  357 | 
  358 |             $text = $this->processText(
  359 |                 $type,
  360 |                 $relatedEntity,
  361 |                 $text,
  362 |                 $user,
  363 |                 true,
  364 |                 $relation,
  365 |                 $skipAcl,
  366 |                 $isHtml
  367 |             );
  368 |         }
  369 | 
  370 |         return $text;
  371 |     }
  372 | 
  373 |     /**
  374 |      * @return Attachment[]
  375 |      */
  376 |     private function copyAttachments(EmailTemplate $template): array
  377 |     {
  378 |         $copiedAttachmentList = [];
  379 | 
  380 |         /** @var iterable<Attachment> $attachmentList */
  381 |         $attachmentList = $this->entityManager
  382 |             ->getRDBRepositoryByClass(EmailTemplate::class)
  383 |             ->getRelation($template, 'attachments')
  384 |             ->find();
  385 | 
  386 |         foreach ($attachmentList as $attachment) {
  387 |             /** @var Attachment $clone */
  388 |             $clone = $this->entityManager->getNewEntity(Attachment::ENTITY_TYPE);
  389 | 
  390 |             $data = $attachment->getValueMap();
  391 | 
  392 |             unset($data->parentType);
  393 |             unset($data->parentId);
  394 |             unset($data->id);
  395 | 
  396 |             $clone->set($data);
  397 |             $clone->set('sourceId', $attachment->getSourceId());
  398 |             $clone->set('storage', $attachment->getStorage());
  399 | 
  400 |             if (!$this->fileStorageManager->exists($attachment)) {
  401 |                 continue;
  402 |             }
  403 | 
  404 |             $this->entityManager->saveEntity($clone);
  405 | 
  406 |             $copiedAttachmentList[] = $clone;
  407 |         }
  408 | 
  409 |         return $copiedAttachmentList;
  410 |     }
  411 | 
  412 |     private function createHtmlizer(Params $params, User $user): Htmlizer
  413 |     {
  414 |         if (!$params->applyAcl()) {
  415 |             return $this->htmlizerFactory->createNoAcl();
  416 |         }
  417 | 
  418 |         return $this->htmlizerFactory->createForUser($user);
  419 |     }
  420 | 
  421 |     private function getEmailAddressRepository(): EmailAddressRepository
  422 |     {
  423 |         /** @var EmailAddressRepository */
  424 |         return $this->entityManager->getRepository(EmailAddress::ENTITY_TYPE);
  425 |     }
  426 | }
===== END FILE: application/Espo/Tools/EmailTemplate/Processor.php =====

===== FILE: application/Espo/Core/Htmlizer/Htmlizer.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Htmlizer;
   31 | 
   32 | use Closure;
   33 | use DOMDocument;
   34 | use DOMElement;
   35 | use DOMException;
   36 | use DOMXPath;
   37 | use Espo\Core\Exceptions\BadRequest;
   38 | use Espo\Core\Exceptions\Forbidden;
   39 | use Espo\Core\ORM\Entity as CoreEntity;
   40 | use Espo\Core\ORM\Type\FieldType;
   41 | use Espo\Core\Select\SelectBuilderFactory;
   42 | use Espo\Entities\Attachment;
   43 | use Espo\Entities\User;
   44 | use Espo\ORM\Name\Attribute;
   45 | use Espo\Repositories\Attachment as AttachmentRepository;
   46 | use Espo\Core\Utils\Json;
   47 | use Espo\Core\Acl;
   48 | use Espo\Core\InjectableFactory;
   49 | use Espo\Core\ServiceFactory;
   50 | use Espo\Core\Utils\Config;
   51 | use Espo\Core\Utils\DateTime;
   52 | use Espo\Core\Utils\Language;
   53 | use Espo\Core\Utils\Log;
   54 | use Espo\Core\Utils\Metadata;
   55 | use Espo\Core\Utils\NumberUtil;
   56 | use Espo\ORM\Collection;
   57 | use Espo\ORM\Entity;
   58 | use Espo\ORM\EntityManager;
   59 | 
   60 | use LightnCandy\Flags;
   61 | use LightnCandy\LightnCandy as LightnCandy;
   62 | 
   63 | use LogicException;
   64 | use RuntimeException;
   65 | use stdClass;
   66 | 
   67 | use const JSON_PRESERVE_ZERO_FRACTION;
   68 | 
   69 | /**
   70 |  * Generates an HTML for an entity. Used by Print-to-PDF, system email notifications.
   71 |  * Not for direct use. Use `TemplateRenderer`.
   72 |  * @internal
   73 |  */
   74 | class Htmlizer
   75 | {
   76 |     private const LINK_LIMIT = 100;
   77 | 
   78 |     public function __construct(
   79 |         private DateTime $dateTime,
   80 |         private NumberUtil $number,
   81 |         private SelectBuilderFactory $selectBuilderFactory,
   82 |         private User $user,
   83 |         private EntityManager $entityManager,
   84 |         private Metadata $metadata,
   85 |         private Language $language,
   86 |         private Config $config,
   87 |         private Log $log,
   88 |         private InjectableFactory $injectableFactory,
   89 |         private ?Acl $acl = null,
   90 |         private ?ServiceFactory $serviceFactory = null,
   91 |     ) {}
   92 | 
   93 |     /**
   94 |      * Generate an HTML for entity by a given template.
   95 |      *
   96 |      * @param ?string $cacheId @deprecated To be skipped.
   97 |      * @param ?array<string, mixed> $additionalData Data will be passed to the template.
   98 |      * @param bool $skipLinks Do not process related records.
   99 |      */
  100 |     public function render(
  101 |         ?Entity $entity,
  102 |         string $template,
  103 |         ?string $cacheId = null,
  104 |         ?array $additionalData = null,
  105 |         bool $skipLinks = false,
  106 |         bool $skipInlineAttachmentHandling = false
  107 |     ): string {
  108 | 
  109 |         $helpers = $this->getHelpers();
  110 | 
  111 |         $template = $this->prepare($template, array_keys($helpers));
  112 | 
  113 |         $code = LightnCandy::compile($template, [
  114 |             'flags' => Flags::FLAG_HANDLEBARSJS | Flags::FLAG_ERROR_EXCEPTION,
  115 |             'helpers' => $helpers,
  116 |         ]);
  117 | 
  118 |         if ($code === false) {
  119 |             throw new RuntimeException("Template compile error.");
  120 |         }
  121 | 
  122 |         /**
  123 |          * @var Closure|false $renderer
  124 |          */
  125 |         $renderer = LightnCandy::prepare($code);
  126 | 
  127 |         if ($renderer === false) {
  128 |             throw new RuntimeException("Template compile error.");
  129 |         }
  130 | 
  131 |         if ($additionalData === null) {
  132 |             $additionalData = [];
  133 |         }
  134 | 
  135 |         $data = $entity ?
  136 |             $this->getDataFromEntity($entity, $skipLinks, 0, $template, $additionalData) :
  137 |             $additionalData;
  138 | 
  139 |         if (!array_key_exists('today', $data)) {
  140 |             $data['today'] = $this->dateTime->getTodayString();
  141 |             $data['today_RAW'] = date('Y-m-d');
  142 |         }
  143 | 
  144 |         if (!array_key_exists('now', $data)) {
  145 |             $data['now'] = $this->dateTime->getNowString();
  146 |             $data['now_RAW'] = date('Y-m-d H:i:s');
  147 |         }
  148 | 
  149 |         $data['__injectableFactory'] = $this->injectableFactory;
  150 |         $data['__config'] = $this->config;
  151 |         $data['__dateTime'] = $this->dateTime;
  152 |         $data['__metadata'] = $this->metadata;
  153 |         $data['__entityManager'] = $this->entityManager;
  154 |         $data['__language'] = $this->language;
  155 |         $data['__serviceFactory'] = $this->serviceFactory;
  156 |         $data['__log'] = $this->log;
  157 |         $data['__entityType'] = $entity?->getEntityType();
  158 | 
  159 |         $html = $renderer($data);
  160 | 
  161 |         if (!$skipInlineAttachmentHandling) {
  162 |             $html = str_replace('?entryPoint=attachment&amp;', '?entryPoint=attachment&', $html);
  163 |         }
  164 | 
  165 |         if (!$skipInlineAttachmentHandling) {
  166 |             /** @var string $html */
  167 |             $html = preg_replace_callback(
  168 |                 '/\?entryPoint=attachment&id=([A-Za-z0-9]*)/',
  169 |                 function ($matches) {
  170 |                     $id = $matches[1];
  171 | 
  172 |                     if (!$id) {
  173 |                         return '';
  174 |                     }
  175 | 
  176 |                     /** @var Attachment $attachment */
  177 |                     $attachment = $this->entityManager->getEntityById(Attachment::ENTITY_TYPE, $id);
  178 | 
  179 |                     if (!$attachment) {
  180 |                         return '';
  181 |                     }
  182 | 
  183 |                     /** @var AttachmentRepository $repository */
  184 |                     $repository = $this->entityManager->getRepository(Attachment::ENTITY_TYPE);
  185 | 
  186 |                     return $repository->getFilePath($attachment);
  187 |                 },
  188 |                 $html
  189 |             );
  190 |         }
  191 | 
  192 |         return $html;
  193 |     }
  194 | 
  195 |     private function format(mixed $value): mixed
  196 |     {
  197 |         if (is_float($value)) {
  198 |             return $this->number->format($value, 2);
  199 |         }
  200 | 
  201 |         if (is_int($value)) {
  202 |             return $this->number->format($value);
  203 |         }
  204 | 
  205 |         if (is_string($value)) {
  206 |             return nl2br($value);
  207 |         }
  208 | 
  209 |         return $value;
  210 |     }
  211 | 
  212 |     /**
  213 |      * @param ?array<string, mixed> $additionalData
  214 |      * @return array<string, mixed>
  215 |      */
  216 |     private function getDataFromEntity(
  217 |         Entity $entity,
  218 |         bool $skipLinks = false,
  219 |         int $level = 0,
  220 |         ?string $template = null,
  221 |         ?array $additionalData = null
  222 |     ): array {
  223 | 
  224 |         $entityType = $entity->getEntityType();
  225 | 
  226 |         $data = get_object_vars($entity->getValueMap());
  227 | 
  228 |         if ($additionalData) {
  229 |             foreach ($additionalData as $k => $value) {
  230 |                 $data[$k] = $value;
  231 |             }
  232 |         }
  233 | 
  234 |         $attributeList = $entity->getAttributeList();
  235 | 
  236 |         $forbiddenAttributeList = [];
  237 |         $skipAttributeList = [];
  238 |         $forbiddenLinkList = [];
  239 | 
  240 |         if ($this->acl) {
  241 |             $forbiddenAttributeList = array_merge(
  242 |                 $this->acl->getScopeForbiddenAttributeList($entityType),
  243 |                 $this->acl->getScopeRestrictedAttributeList(
  244 |                     $entityType,
  245 |                     ['forbidden', 'internal', 'onlyAdmin']
  246 |                 )
  247 |             );
  248 | 
  249 |             $forbiddenLinkList = $this->acl->getScopeRestrictedLinkList(
  250 |                 $entity->getEntityType(),
  251 |                 ['forbidden', 'internal', 'onlyAdmin']
  252 |             );
  253 |         }
  254 | 
  255 |         if (
  256 |             !$skipLinks &&
  257 |             $level === 0 &&
  258 |             $entity->hasId()
  259 |         ) {
  260 |             $this->loadRelatedCollections($entity, $template, $data);
  261 |         }
  262 | 
  263 |         foreach ($data as $key => $value) {
  264 |             if ($value instanceof Collection) {
  265 |                 $skipAttributeList[] = $key;
  266 | 
  267 |                 /** @var iterable<Entity> $collection */
  268 |                 $collection = $value;
  269 | 
  270 |                 $list = [];
  271 | 
  272 |                 foreach ($collection as $item) {
  273 |                     $list[] = $this->getDataFromEntity($item, $skipLinks, $level + 1);
  274 |                 }
  275 | 
  276 |                 $data[$key] = $list;
  277 |             }
  278 |         }
  279 | 
  280 |         foreach ($attributeList as $attribute) {
  281 |             if (in_array($attribute, $forbiddenAttributeList)) {
  282 |                 unset($data[$attribute]);
  283 | 
  284 |                 continue;
  285 |             }
  286 | 
  287 |             if (in_array($attribute, $skipAttributeList)) {
  288 |                 continue;
  289 |             }
  290 | 
  291 |             if ($additionalData && array_key_exists($attribute, $additionalData)) {
  292 |                 continue;
  293 |             }
  294 | 
  295 |             $type = $entity->getAttributeType($attribute);
  296 | 
  297 |             $fieldType = null;
  298 | 
  299 |             if ($entity instanceof CoreEntity) {
  300 |                 $fieldType = $entity->getAttributeParam($attribute, 'fieldType');
  301 |             }
  302 | 
  303 |             if ($type == Entity::DATETIME) {
  304 |                 if (!empty($data[$attribute])) {
  305 |                     $data[$attribute . '_RAW'] = $data[$attribute];
  306 |                     $data[$attribute] = $this->dateTime->convertSystemDateTime($data[$attribute]);
  307 |                 }
  308 |             } else if ($type == Entity::DATE) {
  309 |                 if (!empty($data[$attribute])) {
  310 |                     $data[$attribute . '_RAW'] = $data[$attribute];
  311 |                     $data[$attribute] = $this->dateTime->convertSystemDate($data[$attribute]);
  312 |                 }
  313 |             } else if ($type == Entity::JSON_ARRAY) {
  314 |                 if (!empty($data[$attribute])) {
  315 |                     $list = $data[$attribute];
  316 | 
  317 |                     $newList = [];
  318 | 
  319 |                     foreach ($list as $item) {
  320 |                         $v = $item;
  321 | 
  322 |                         if ($item instanceof stdClass) {
  323 |                             $v = json_decode(
  324 |                                 Json::encode($v, JSON_PRESERVE_ZERO_FRACTION),
  325 |                                 true
  326 |                             );
  327 |                         }
  328 | 
  329 |                         if (is_array($v)) {
  330 |                             foreach ($v as $k => $w) {
  331 |                                 $keyRaw = $k . '_RAW';
  332 |                                 $v[$keyRaw] = $v[$k];
  333 |                                 $v[$k] = $this->format($v[$k]);
  334 |                             }
  335 |                         }
  336 | 
  337 |                         $newList[] = $v;
  338 |                     }
  339 |                     $data[$attribute] = $newList;
  340 |                 }
  341 |             } else if ($type == Entity::JSON_OBJECT) {
  342 |                 if (!empty($data[$attribute])) {
  343 |                     $value = $data[$attribute];
  344 | 
  345 |                     if ($value instanceof stdClass) {
  346 |                         $data[$attribute] = json_decode(
  347 |                             Json::encode($value, JSON_PRESERVE_ZERO_FRACTION),
  348 |                             true
  349 |                         );
  350 |                     }
  351 | 
  352 |                     foreach ($data[$attribute] as $k => $w) {
  353 |                         $keyRaw = $k . '_RAW';
  354 | 
  355 |                         $data[$attribute][$keyRaw] = $data[$attribute][$k];
  356 |                         $data[$attribute][$k] = $this->format($data[$attribute][$k]);
  357 |                     }
  358 |                 }
  359 |             } else if ($type === Entity::PASSWORD) {
  360 |                 unset($data[$attribute]);
  361 |             }
  362 | 
  363 |             if (
  364 |                 $fieldType === FieldType::CURRENCY &&
  365 |                 $entity instanceof CoreEntity &&
  366 |                 $entity->getAttributeParam($attribute, 'attributeRole') === 'currency'
  367 |             ) {
  368 |                 $currencyValue = $data[$attribute] ?? null;
  369 | 
  370 |                 if ($currencyValue) {
  371 |                     $data[$attribute . 'Symbol'] =
  372 |                         $this->metadata->get(['app', 'currency', 'symbolMap', $currencyValue]);
  373 |                 }
  374 |             }
  375 | 
  376 |             if (array_key_exists($attribute, $data)) {
  377 |                 $keyRaw = $attribute . '_RAW';
  378 | 
  379 |                 if (!isset($data[$keyRaw])) {
  380 |                     $data[$keyRaw] = $data[$attribute];
  381 |                 }
  382 | 
  383 |                 $fieldType = $this->getFieldType($entity->getEntityType(), $attribute);
  384 | 
  385 |                 if ($fieldType === FieldType::ENUM) {
  386 |                     $data[$attribute] = $this->language->translateOption(
  387 |                         $data[$attribute], $attribute, $entity->getEntityType()
  388 |                     );
  389 | 
  390 |                     $translationPath = $this->metadata
  391 |                         ->get(['entityDefs', $entity->getEntityType(), 'fields', $attribute, 'translation']);
  392 | 
  393 |                     if ($translationPath) {
  394 |                         $data[$attribute] = $this->language->get($translationPath . '.' . $attribute, $data[$attribute]);
  395 |                     }
  396 |                 }
  397 | 
  398 |                 $data[$attribute] = $this->format($data[$attribute]);
  399 |             }
  400 |         }
  401 | 
  402 |         if (!$skipLinks) {
  403 |             foreach ($entity->getRelationList() as $relation) {
  404 |                 if (in_array($relation, $forbiddenLinkList)) {
  405 |                     continue;
  406 |                 }
  407 | 
  408 |                 $relationType = $entity->getRelationType($relation);
  409 | 
  410 |                 if (
  411 |                     $relationType !== Entity::BELONGS_TO &&
  412 |                     $relationType !== Entity::BELONGS_TO_PARENT
  413 |                 ) {
  414 |                     continue;
  415 |                 }
  416 | 
  417 |                 $relatedEntity = $this->entityManager
  418 |                     ->getRDBRepository($entity->getEntityType())
  419 |                     ->getRelation($entity, $relation)
  420 |                     ->findOne();
  421 | 
  422 |                 if (!$relatedEntity) {
  423 |                     continue;
  424 |                 }
  425 | 
  426 |                 if ($this->acl && !$this->acl->checkEntityRead($relatedEntity)) {
  427 |                     continue;
  428 |                 }
  429 | 
  430 |                 $data[$relation] = $this->getDataFromEntity($relatedEntity, true, $level + 1);
  431 |             }
  432 |         }
  433 | 
  434 |         return $data;
  435 |     }
  436 | 
  437 |     /**
  438 |      * @param array<string, mixed> $data
  439 |      */
  440 |     private function loadRelatedCollections(Entity $entity, ?string $template, array &$data): void
  441 |     {
  442 |         foreach ($entity->getRelationList() as $relation) {
  443 |             $collection = $this->loadRelatedCollection($entity, $relation, $template);
  444 | 
  445 |             if ($collection) {
  446 |                 $data[$relation] = $collection;
  447 |             }
  448 |         }
  449 |     }
  450 | 
  451 |     /**
  452 |      * @return ?Collection<Entity>
  453 |      */
  454 |     private function loadRelatedCollection(Entity $entity, string $relation, ?string $template): ?Collection
  455 |     {
  456 |         $limit = $this->config->get('htmlizerLinkLimit', self::LINK_LIMIT);
  457 | 
  458 |         $orderData = $this->getRelationOrder($entity->getEntityType(), $relation);
  459 | 
  460 |         $entityDefs = $this->entityManager
  461 |             ->getDefs()
  462 |             ->getEntity($entity->getEntityType());
  463 | 
  464 |         if (
  465 |             $entity instanceof CoreEntity &&
  466 |             $entity->hasLinkMultipleField($relation) &&
  467 |             $entityDefs->hasField($relation) &&
  468 |             !$entityDefs->getField($relation)->getParam('noLoad')
  469 |         ) {
  470 |             return $this->entityManager
  471 |                 ->getRDBRepository($entity->getEntityType())
  472 |                 ->getRelation($entity, $relation)
  473 |                 ->limit(0, $limit)
  474 |                 ->order($orderData)
  475 |                 ->find();
  476 |         }
  477 | 
  478 |         if (
  479 |             $template &&
  480 |             in_array(
  481 |                 $entity->getRelationType($relation),
  482 |                 [
  483 |                     Entity::HAS_MANY,
  484 |                     Entity::MANY_MANY,
  485 |                     Entity::HAS_CHILDREN,
  486 |                 ]
  487 |             ) &&
  488 |             mb_stripos($template, '{{#each ' . $relation . '}}') !== false
  489 |         ) {
  490 |             $foreignEntityType = $this->entityManager
  491 |                 ->getDefs()
  492 |                 ->getEntity($entity->getEntityType())
  493 |                 ->getRelation($relation)
  494 |                 ->getForeignEntityType();
  495 | 
  496 |             $selectBuilder = $this->selectBuilderFactory->create();
  497 | 
  498 |             $selectBuilder->from($foreignEntityType);
  499 | 
  500 |             if ($this->acl) {
  501 |                 $selectBuilder
  502 |                     ->forUser($this->user)
  503 |                     ->withAccessControlFilter();
  504 |             }
  505 | 
  506 |             try {
  507 |                 $query = $selectBuilder->build();
  508 |             } catch (BadRequest|Forbidden $e) {
  509 |                 throw new RuntimeException($e->getMessage(), 0, $e);
  510 |             }
  511 | 
  512 |             return $this->entityManager
  513 |                 ->getRDBRepository($entity->getEntityType())
  514 |                 ->getRelation($entity, $relation)
  515 |                 ->clone($query)
  516 |                 ->limit(0, $limit)
  517 |                 ->order($orderData)
  518 |                 ->find();
  519 |         }
  520 | 
  521 |         return null;
  522 |     }
  523 | 
  524 |     /**
  525 |      * @return array<string, callable>
  526 |      */
  527 |     private function getHelpers(): array
  528 |     {
  529 |         $helpers = [
  530 |             'and' => function () {
  531 |                 $args = func_get_args();
  532 | 
  533 |                 if (count($args) === 1) {
  534 |                     return false;
  535 |                 }
  536 | 
  537 |                 for ($i = 0; $i < count($args) - 1; $i++) {
  538 |                     $arg = $args[$i];
  539 | 
  540 |                     if (!$arg) {
  541 |                         return false;
  542 |                     }
  543 |                 }
  544 | 
  545 |                 return true;
  546 |             },
  547 |             'or' => function () {
  548 |                 $args = func_get_args();
  549 | 
  550 |                 for ($i = 0; $i < count($args) - 1; $i++) {
  551 |                     $arg = $args[$i];
  552 | 
  553 |                     if (!$arg) {
  554 |                         return true;
  555 |                     }
  556 |                 }
  557 | 
  558 |                 return false;
  559 |             },
  560 |             'not' => function () {
  561 |                 $args = func_get_args();
  562 | 
  563 |                 if (count($args) !== 2) {
  564 |                     return false;
  565 |                 }
  566 | 
  567 |                 $arg = $args[0];
  568 | 
  569 |                 return !$arg;
  570 |             },
  571 |             'equal' => function () {
  572 |                 $args = func_get_args();
  573 | 
  574 |                 $arg1 = $args[0] ?? null;
  575 |                 $arg2 = $args[1] ?? null;
  576 | 
  577 |                 return $arg1 === $arg2;
  578 |             },
  579 |             'notEqual' => function () {
  580 |                 $args = func_get_args();
  581 | 
  582 |                 $arg1 = $args[0] ?? null;
  583 |                 $arg2 = $args[1] ?? null;
  584 | 
  585 |                 return $arg1 !== $arg2;
  586 |             },
  587 |             'file' => function () {
  588 |                 $args = func_get_args();
  589 | 
  590 |                 $id = $args[0] ?? null;
  591 | 
  592 |                 if (!$id) {
  593 |                     return '';
  594 |                 }
  595 | 
  596 |                 /** @noinspection PhpUndefinedClassInspection */
  597 |                 /** @noinspection PhpUndefinedNamespaceInspection */
  598 |                 /** @phpstan-ignore-next-line */
  599 |                 return new LightnCandy\SafeString("?entryPoint=attachment&id=" . $id);
  600 |             },
  601 |             'pagebreak' => function () {
  602 |                 /** @noinspection PhpUndefinedClassInspection, HtmlUnknownAttribute */
  603 |                 /** @noinspection PhpUndefinedNamespaceInspection */
  604 |                 /** @phpstan-ignore-next-line */
  605 |                 return new LightnCandy\SafeString('<br pagebreak="true">');
  606 |             },
  607 |             'imageTag' => function () {
  608 |                 $args = func_get_args();
  609 | 
  610 |                 $context = $args[count($args) - 1];
  611 | 
  612 |                 $field = $context['hash']['field'] ?? null;
  613 | 
  614 |                 $id = null;
  615 | 
  616 |                 if ($field) {
  617 |                     $id = $context['_this'][$field . 'Id'] ?? null;
  618 |                 } else if (count($args) > 1) {
  619 |                     $id = $args[0];
  620 |                 }
  621 | 
  622 |                 if (!$id || !is_string($id)) {
  623 |                     return null;
  624 |                 }
  625 | 
  626 |                 $width = $context['hash']['width'] ?? null;
  627 |                 $height = $context['hash']['height'] ?? null;
  628 | 
  629 |                 $attributesPart = "";
  630 | 
  631 |                 if ($width) {
  632 |                     $attributesPart .= " width=\"$width\"";
  633 |                 }
  634 | 
  635 |                 if ($height) {
  636 |                     $attributesPart .= " height=\"$height\"";
  637 |                 }
  638 | 
  639 |                 /** @noinspection HtmlRequiredAltAttribute */
  640 |                 $html = "<img src=\"?entryPoint=attachment&id=$id\"$attributesPart>";
  641 | 
  642 |                 /** @noinspection PhpUndefinedNamespaceInspection */
  643 |                 /** @noinspection PhpUndefinedClassInspection */
  644 |                 /** @phpstan-ignore-next-line */
  645 |                 return new LightnCandy\SafeString($html);
  646 |             },
  647 |             'var' => function () {
  648 |                 $args = func_get_args();
  649 | 
  650 |                 $c = $args[1] ?? [];
  651 |                 $key = $args[0] ?? null;
  652 | 
  653 |                 if (is_null($key)) {
  654 |                     return null;
  655 |                 }
  656 | 
  657 |                 return $c[$key] ?? null;
  658 |             },
  659 |             'numberFormat' => function () {
  660 |                 $args = func_get_args();
  661 | 
  662 |                 if (count($args) !== 2) {
  663 |                     return null;
  664 |                 }
  665 | 
  666 |                 $context = $args[count($args) - 1];
  667 |                 $number = $args[0] ?? null;
  668 | 
  669 |                 if (is_null($number)) {
  670 |                     return '';
  671 |                 }
  672 | 
  673 |                 $decimals = $context['hash']['decimals'] ?? 0;
  674 |                 $decimalPoint = $context['hash']['decimalPoint'] ?? '.';
  675 |                 $thousandsSeparator = $context['hash']['thousandsSeparator'] ?? ',';
  676 | 
  677 |                 return number_format((float) $number, $decimals, $decimalPoint, $thousandsSeparator);
  678 |             },
  679 |             'dateFormat' => function () {
  680 |                 $args = func_get_args();
  681 | 
  682 |                 if (count($args) !== 2) {
  683 |                     return null;
  684 |                 }
  685 | 
  686 |                 $context = $args[count($args) - 1];
  687 |                 $dateValue = $args[0];
  688 | 
  689 |                 $format = $context['hash']['format'] ?? null;
  690 |                 $timezone = $context['hash']['timezone'] ?? null;
  691 |                 $language = $context['hash']['language'] ?? null;
  692 |                 $dateTime = $context['data']['root']['__dateTime'];
  693 | 
  694 |                 if (strlen($dateValue) > 11) {
  695 |                     return $dateTime->convertSystemDateTime($dateValue, $timezone, $format, $language);
  696 |                 }
  697 | 
  698 |                 return $dateTime->convertSystemDate($dateValue, $format, $language);
  699 |             },
  700 |             'barcodeImage' => function () {
  701 |                 $args = func_get_args();
  702 | 
  703 |                 if (count($args) !== 2) {
  704 |                     return null;
  705 |                 }
  706 | 
  707 |                 $context = $args[count($args) - 1];
  708 |                 $value = $args[0];
  709 | 
  710 |                 $params = $context['hash'];
  711 |                 $params['value'] = $value;
  712 | 
  713 |                 /** @phpstan-ignore-next-line */
  714 |                 $paramsString = urlencode(json_encode($params));
  715 | 
  716 |                 /** @noinspection PhpUndefinedNamespaceInspection */
  717 |                 /** @noinspection PhpUndefinedClassInspection */
  718 |                 /** @phpstan-ignore-next-line */
  719 |                 return new LightnCandy\SafeString("<barcodeimage data=\"$paramsString\"/>");
  720 |             },
  721 |             'ifEqual' => function () {
  722 |                 $args = func_get_args();
  723 |                 $context = $args[count($args) - 1];
  724 | 
  725 |                 if ($args[0] === $args[1]) {
  726 |                     return $context['fn']();
  727 |                 }
  728 | 
  729 |                 return $context['inverse'] ? $context['inverse']() : '';
  730 |             },
  731 |             'ifNotEqual' => function () {
  732 |                 $args = func_get_args();
  733 | 
  734 |                 $context = $args[count($args) - 1];
  735 | 
  736 |                 if ($args[0] !== $args[1]) {
  737 |                     return $context['fn']();
  738 |                 }
  739 | 
  740 |                 return $context['inverse'] ? $context['inverse']() : '';
  741 |             },
  742 |             'ifInArray' => function () {
  743 |                 $args = func_get_args();
  744 | 
  745 |                 $context = $args[count($args) - 1];
  746 | 
  747 |                 $array = $args[1] ?? [];
  748 | 
  749 |                 if (in_array($args[0], $array)) {
  750 |                     return $context['fn']();
  751 |                 }
  752 | 
  753 |                 return $context['inverse'] ? $context['inverse']() : '';
  754 |             },
  755 |             'ifMultipleOf' => function () {
  756 |                 $args = func_get_args();
  757 | 
  758 |                 $context = $args[count($args) - 1];
  759 | 
  760 |                 if ($args[0] % $args[1] === 0) {
  761 |                     return $context['fn']();
  762 |                 }
  763 | 
  764 |                 return $context['inverse'] ? $context['inverse']() : '';
  765 |             },
  766 |             'checkboxTag' => function () {
  767 |                 $args = func_get_args();
  768 | 
  769 |                 $context = $args[count($args) - 1];
  770 | 
  771 |                 if (count($args) < 2) {
  772 |                     return null;
  773 |                 }
  774 | 
  775 |                 $color = $context['hash']['color'] ?? '#000';
  776 | 
  777 |                 $option = $context['hash']['option'] ?? null;
  778 | 
  779 |                 if (is_null($option)) {
  780 |                     return null;
  781 |                 }
  782 | 
  783 |                 $option = strval($option);
  784 | 
  785 |                 $list = $args[0] ?? [];
  786 | 
  787 |                 if (!is_array($list)) {
  788 |                     return null;
  789 |                 }
  790 | 
  791 |                 $css = "font-family: zapfdingbats; color: $color";
  792 | 
  793 |                 if (in_array($option, $list)) {
  794 |                     $html =
  795 |                         '<input type="checkbox" checked="checked" name="1" ' .
  796 |                         'readonly="true" value="1" style="'.$css.'">';
  797 |                 } else {
  798 |                     $html = '<input type="checkbox" name="1" readonly="true" value="1" style="color: '.$css.'">';
  799 |                 }
  800 | 
  801 |                 /** @noinspection PhpUndefinedNamespaceInspection */
  802 |                 /** @noinspection PhpUndefinedClassInspection */
  803 |                 /** @phpstan-ignore-next-line */
  804 |                 return new LightnCandy\SafeString($html);
  805 |             },
  806 |         ];
  807 | 
  808 |         $customHelper = function () {
  809 |             $args = func_get_args();
  810 |             $argumentList = array_slice($args, 0, -1);
  811 |             $context = $args[count($args) - 1];
  812 | 
  813 |             $options = $context['hash'];
  814 |             $rootData = $context['data']['root'];
  815 | 
  816 |             $injectableFactory = $rootData['__injectableFactory'];
  817 |             $metadata = $rootData['__metadata'];
  818 | 
  819 |             $name = $context['name'];
  820 | 
  821 |             $className = $metadata->get(['app', 'templateHelpers', $name]);
  822 | 
  823 |             // Not using FQN deliberately.
  824 |             /** @noinspection PhpFullyQualifiedNameUsageInspection */
  825 |             $data = new \Espo\Core\Htmlizer\Helper\Data(
  826 |                 $name,
  827 |                 $argumentList,
  828 |                 (object) $options,
  829 |                 $context['_this'],
  830 |                 $rootData,
  831 |                 $context['fn'] ?? null,
  832 |                 $context['inverse'] ?? null,
  833 |                 //$context['fn.blockParams'],
  834 |             );
  835 | 
  836 |             $helper = $injectableFactory->create($className);
  837 | 
  838 |             $result = $helper->render($data);
  839 | 
  840 |             $value = $result->getValue();
  841 | 
  842 |             /** @noinspection PhpFullyQualifiedNameUsageInspection */
  843 |             if ($value instanceof \Espo\Core\Htmlizer\Helper\SafeString) {
  844 |                 return $value->getWrappee();
  845 |             }
  846 | 
  847 |             return $value;
  848 |         };
  849 | 
  850 |         $additionalHelpers = array_filter(
  851 |             $this->metadata->get(['app', 'templateHelpers']) ?? [],
  852 |             function (string $item) {
  853 |                 return str_contains($item, '::');
  854 |             }
  855 |         );
  856 | 
  857 |         $helpers = array_merge($helpers, $additionalHelpers);
  858 | 
  859 |         $additionalHelper2NameList = array_keys(
  860 |             array_filter(
  861 |                 $this->metadata->get(['app', 'templateHelpers']) ?? [],
  862 |                 function (string $item) {
  863 |                     return !str_contains($item, '::');
  864 |                 }
  865 |             )
  866 |         );
  867 | 
  868 |         foreach ($additionalHelper2NameList as $name) {
  869 |             $helpers[$name] = $customHelper;
  870 |         }
  871 | 
  872 |         return $helpers;
  873 |     }
  874 | 
  875 |     private function getFieldType(string $entityType, string $field): ?string
  876 |     {
  877 |         return $this->metadata->get(['entityDefs', $entityType, 'fields', $field, 'type']);
  878 |     }
  879 | 
  880 |     /**
  881 |      * @return array<int, array{string, string}>
  882 |      */
  883 |     private function getRelationOrder(string $entityType, string $relation): array
  884 |     {
  885 |         $relationDefs = $this->entityManager
  886 |             ->getDefs()
  887 |             ->getEntity($entityType)
  888 |             ->getRelation($relation);
  889 | 
  890 |         if (!$relationDefs->hasForeignEntityType()) {
  891 |             return [];
  892 |         }
  893 | 
  894 |         $foreignEntityType = $relationDefs->getForeignEntityType();
  895 | 
  896 |         $collectionParams = $this->entityManager
  897 |             ->getDefs()
  898 |             ->getEntity($foreignEntityType)
  899 |             ->getParam('collection') ?? [];
  900 | 
  901 |         $order = $collectionParams['order'] ?? null;
  902 |         $orderBy = $collectionParams['orderBy'] ?? null;
  903 | 
  904 |         if ($order === null && $orderBy === null) {
  905 |             return [];
  906 |         }
  907 | 
  908 |         if ($orderBy === null) {
  909 |             $orderBy = Attribute::ID;
  910 |         }
  911 | 
  912 |         return [[$orderBy, $order]];
  913 |     }
  914 | 
  915 |     /**
  916 |      * @param string[] $helpers
  917 |      */
  918 |     private function handleAttributeHelper(string $template, string $attribute, string $helper, array $helpers): string
  919 |     {
  920 |         if ($template === '') {
  921 |             return $template;
  922 |         }
  923 | 
  924 |         if (!extension_loaded('dom')) {
  925 |             $this->log->warning("Extension 'dom' is not enabled. HTML templating functionality is restricted.");
  926 | 
  927 |             return $template;
  928 |         }
  929 | 
  930 |         $xml = new DOMDocument();
  931 | 
  932 |         $loadResult = $xml->loadHTML($template);
  933 | 
  934 |         if ($loadResult === false) {
  935 |             $this->log->warning("HTML template parsing error.");
  936 | 
  937 |             return $template;
  938 |         }
  939 | 
  940 |         $xpath = new DOMXPath($xml);
  941 | 
  942 |         $found = false;
  943 | 
  944 |         $elements = $xpath->query("//*[@$attribute]");
  945 | 
  946 |         if (!$elements) {
  947 |             return $template;
  948 |         }
  949 | 
  950 |         foreach ($elements as $element) {
  951 |             if (!$element instanceof DOMElement) {
  952 |                 continue;
  953 |             }
  954 | 
  955 |             try {
  956 |                 $wrapperElement = $xml->createElement("$attribute-wrapper");
  957 | 
  958 |                 if (!$wrapperElement) {
  959 |                     throw new LogicException();
  960 |                 }
  961 | 
  962 |                 $wrapperElement->setAttribute('v', $element->getAttribute($attribute));
  963 |             } catch (DOMException $e) {
  964 |                 throw new LogicException($e->getMessage());
  965 |             }
  966 | 
  967 |             $parentNode = $element->parentNode;
  968 | 
  969 |             if (!$parentNode) {
  970 |                 throw new LogicException();
  971 |             }
  972 | 
  973 |             $newElement = $xml->importNode($element->cloneNode(true));
  974 | 
  975 |             if (!$newElement instanceof DOMElement) {
  976 |                 throw new LogicException();
  977 |             }
  978 | 
  979 |             $newElement->removeAttribute($attribute);
  980 | 
  981 |             $wrapperElement->appendChild($newElement);
  982 |             $parentNode->replaceChild($wrapperElement, $element);
  983 | 
  984 |             $found = true;
  985 |         }
  986 | 
  987 |         if (!$found) {
  988 |             return $template;
  989 |         }
  990 | 
  991 |         $newTemplate = $xml->saveXML();
  992 | 
  993 |         if ($newTemplate === false || !is_string($newTemplate)) {
  994 |             $this->log->warning("DOM save error.");
  995 | 
  996 |             return $template;
  997 |         }
  998 | 
  999 |         $newTemplate = str_replace("</$attribute-wrapper>", "{{/$helper}}", $newTemplate);
 1000 | 
 1001 |         $from = strpos($newTemplate,'<body>') + 6;
 1002 |         $to = strrpos($newTemplate, '</body>') - strlen($newTemplate);
 1003 | 
 1004 |         $newTemplate = substr($newTemplate, $from, $to);
 1005 | 
 1006 |         $regExp = '/<' . $attribute . '-wrapper v="{{(.*?)}}">/';
 1007 | 
 1008 |         $newTemplate = preg_replace_callback($regExp, function ($matches) use ($helpers, $helper) {
 1009 |             $expression = trim($matches[1]);
 1010 | 
 1011 |             $isHelper = false;
 1012 | 
 1013 |             foreach ($helpers as $it) {
 1014 |                 if (str_starts_with($expression, $it . ' ')) {
 1015 |                     $isHelper = true;
 1016 | 
 1017 |                     break;
 1018 |                 }
 1019 |             }
 1020 | 
 1021 |             if ($isHelper) {
 1022 |                 $expression = "($expression)";
 1023 |             }
 1024 | 
 1025 |             return "{{#$helper $expression}}";
 1026 |         }, $newTemplate);
 1027 | 
 1028 |         return $newTemplate ?? '';
 1029 |     }
 1030 | 
 1031 |     /**
 1032 |      * @param string[] $helpers
 1033 |      */
 1034 |     private function prepare(string $template, array $helpers): string
 1035 |     {
 1036 |         $template = str_replace('<tcpdf ', '', $template);
 1037 | 
 1038 |         $template = $this->handleAttributeHelper($template, 'iterate', 'each', $helpers);
 1039 |         /** @noinspection PhpUnnecessaryLocalVariableInspection */
 1040 |         $template = $this->handleAttributeHelper($template, 'x-if', 'if', $helpers);
 1041 | 
 1042 |         return $template;
 1043 |     }
 1044 | }
===== END FILE: application/Espo/Core/Htmlizer/Htmlizer.php =====

===== FILE: application/Espo/Core/Mail/Importer/DefaultImporter.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Mail\Importer;
   31 | 
   32 | use Espo\Core\Field\DateTime as DateTimeField;
   33 | use Espo\Core\Field\LinkMultiple;
   34 | use Espo\Core\Field\LinkParent;
   35 | use Espo\Core\Job\Job\Data as JobData;
   36 | use Espo\Core\Job\JobSchedulerFactory;
   37 | use Espo\Core\Mail\FiltersMatcher;
   38 | use Espo\Core\Mail\Importer;
   39 | use Espo\Core\Mail\Message;
   40 | use Espo\Core\Mail\MessageWrapper;
   41 | use Espo\Core\Mail\Parser;
   42 | use Espo\Core\Mail\ParserFactory;
   43 | use Espo\Core\Name\Field;
   44 | use Espo\Core\ORM\Repository\Option\SaveOption;
   45 | use Espo\Core\Notification\AssignmentNotificator;
   46 | use Espo\Core\Notification\AssignmentNotificatorFactory;
   47 | use Espo\Core\Notification\AssignmentNotificator\Params as AssignmentNotificatorParams;
   48 | use Espo\Core\Utils\Config;
   49 | use Espo\Core\FieldProcessing\Relation\LinkMultipleSaver;
   50 | use Espo\Core\FieldProcessing\Saver\Params as SaverParams;
   51 | use Espo\Core\Job\QueueName;
   52 | use Espo\Core\ORM\Entity as CoreEntity;
   53 | use Espo\Entities\Attachment;
   54 | use Espo\Entities\Email;
   55 | use Espo\Entities\EmailFilter;
   56 | use Espo\Entities\GroupEmailFolder;
   57 | use Espo\Entities\Team;
   58 | use Espo\Entities\User;
   59 | use Espo\ORM\Name\Attribute;
   60 | use Espo\ORM\Query\Part\Condition;
   61 | use Espo\ORM\Query\Part\Expression;
   62 | use Espo\ORM\Query\SelectBuilder;
   63 | use Espo\Repositories\Email as EmailRepository;
   64 | use Espo\ORM\EntityManager;
   65 | use Espo\Tools\Stream\Jobs\ProcessNoteAcl;
   66 | 
   67 | use DateTime;
   68 | use Exception;
   69 | 
   70 | class DefaultImporter implements Importer
   71 | {
   72 |     private const SUBJECT_MAX_LENGTH = 255;
   73 |     private const PROCESS_ACL_DELAY_PERIOD = '5 seconds';
   74 | 
   75 |     /** @var AssignmentNotificator<Email>  */
   76 |     private AssignmentNotificator $notificator;
   77 |     private FiltersMatcher $filtersMatcher;
   78 | 
   79 |     public function __construct(
   80 |         private EntityManager $entityManager,
   81 |         private Config $config,
   82 |         AssignmentNotificatorFactory $notificatorFactory,
   83 |         private ParserFactory $parserFactory,
   84 |         private LinkMultipleSaver $linkMultipleSaver,
   85 |         private DuplicateFinder $duplicateFinder,
   86 |         private JobSchedulerFactory $jobSchedulerFactory,
   87 |         private ParentFinder $parentFinder
   88 |     ) {
   89 |         $this->notificator = $notificatorFactory->createByClass(Email::class);
   90 |         $this->filtersMatcher = new FiltersMatcher();
   91 |     }
   92 | 
   93 |     public function import(Message $message, Data $data): ?Email
   94 |     {
   95 |         $parser = $this->getParser($message);
   96 | 
   97 |         $email = $this->entityManager->getRDBRepositoryByClass(Email::class)->getNew();
   98 |         $email->set('isBeingImported', true);
   99 | 
  100 |         $subject = $this->getSubject($parser, $message);
  101 | 
  102 |         $email
  103 |             ->setSubject($subject)
  104 |             ->setStatus(Email::STATUS_ARCHIVED)
  105 |             ->setIsHtml(false)
  106 |             ->setGroupFolderId($data->getGroupEmailFolderId())
  107 |             ->setTeams(LinkMultiple::create()->withAddedIdList($data->getTeamIdList()));
  108 | 
  109 |         if ($data->getAssignedUserId()) {
  110 |             $email->setAssignedUserId($data->getAssignedUserId());
  111 |             $email->addAssignedUserId($data->getAssignedUserId());
  112 |         }
  113 | 
  114 |         foreach ($data->getUserIdList() as $uId) {
  115 |             $email->addUserId($uId);
  116 |         }
  117 | 
  118 |         $this->setFromStrings($parser, $message, $email);
  119 |         $this->setAddresses($parser, $message, $email);
  120 | 
  121 |         foreach ($data->getFolderData() as $uId => $folderId) {
  122 |             $email->setUserColumnFolderId($uId, $folderId);
  123 |         }
  124 | 
  125 |         $toSkip = $this->processFilters($email, $data->getFilterList(), true);
  126 | 
  127 |         if ($toSkip) {
  128 |             return null;
  129 |         }
  130 | 
  131 |         $isSystemEmail = $this->processMessageId($parser, $message, $email);
  132 | 
  133 |         if ($isSystemEmail) {
  134 |             return null;
  135 |         }
  136 | 
  137 |         $this->processDate($parser, $message, $email);
  138 | 
  139 |         $duplicate = $this->findDuplicate($email, $message);
  140 | 
  141 |         if ($duplicate && $duplicate->getStatus() !== Email::STATUS_BEING_IMPORTED) {
  142 |             $this->entityManager->refreshEntity($duplicate);
  143 | 
  144 |             $this->processDuplicate($duplicate, $data, $email->getGroupFolder()?->getId());
  145 | 
  146 |             return $duplicate;
  147 |         }
  148 | 
  149 |         $this->processDeliveryDate($parser, $message, $email);
  150 | 
  151 |         if (!$email->getDateSent()) {
  152 |             $email->setDateSent(DateTimeField::createNow());
  153 |         }
  154 | 
  155 |         $inlineAttachmentList = [];
  156 | 
  157 |         if (!$data->fetchOnlyHeader()) {
  158 |             $inlineAttachmentList = $parser->getInlineAttachmentList($message, $email);
  159 | 
  160 |             $toSkip = $this->processFilters($email, $data->getFilterList());
  161 | 
  162 |             if ($toSkip) {
  163 |                 return null;
  164 |             }
  165 |         } else {
  166 |             $email->setBody('Not fetched. The email size exceeds the limit.');
  167 |             $email->setIsHtml(false);
  168 |         }
  169 | 
  170 |         $this->processInReplyTo($parser, $message, $email);
  171 | 
  172 |         $parentFound = $this->parentFinder->find($email, $message);
  173 | 
  174 |         if ($parentFound) {
  175 |             $email->setParent($parentFound);
  176 |         }
  177 | 
  178 |         if (!$duplicate) {
  179 |             $this->entityManager->getLocker()->lockExclusive(Email::ENTITY_TYPE);
  180 | 
  181 |             $duplicate = $this->findDuplicate($email, $message);
  182 | 
  183 |             if ($duplicate) {
  184 |                 $this->entityManager->getLocker()->rollback();
  185 | 
  186 |                 if ($duplicate->getStatus() !== Email::STATUS_BEING_IMPORTED) {
  187 |                     $this->entityManager->refreshEntity($duplicate);
  188 | 
  189 |                     $this->processDuplicate($duplicate, $data, $email->getGroupFolder()?->getId());
  190 | 
  191 |                     return $duplicate;
  192 |                 }
  193 |             }
  194 |         }
  195 | 
  196 |         if ($duplicate) {
  197 |             $this->copyAttributesToDuplicate($email, $duplicate);
  198 |             $this->getEmailRepository()->fillAccount($duplicate);
  199 | 
  200 |             $this->processDuplicate($duplicate, $data, $email->getGroupFolder()?->getId());
  201 | 
  202 |             return $duplicate;
  203 |         }
  204 | 
  205 |         if (!$email->getMessageId()) {
  206 |             $email->setDummyMessageId();
  207 |         }
  208 | 
  209 |         $email->setStatus(Email::STATUS_BEING_IMPORTED);
  210 | 
  211 |         $this->entityManager->saveEntity($email, [
  212 |             SaveOption::SKIP_ALL => true,
  213 |             SaveOption::KEEP_NEW => true,
  214 |         ]);
  215 | 
  216 |         $this->entityManager->getLocker()->commit();
  217 | 
  218 |         if ($parentFound) {
  219 |             $this->processEmailWithParent($email);
  220 |         }
  221 | 
  222 |         $email->setStatus(Email::STATUS_ARCHIVED);
  223 | 
  224 |         $this->processFinalTransactionalSave($email);
  225 |         $this->processAttachmentSave($inlineAttachmentList, $email);
  226 | 
  227 |         return $email;
  228 |     }
  229 | 
  230 |     private function copyAttributesToDuplicate(Email $email, Email $duplicate): void
  231 |     {
  232 |         $duplicate->set([
  233 |             'from' => $email->get('from'),
  234 |             'to' => $email->get('to'),
  235 |             'cc' => $email->get('cc'),
  236 |             'bcc' => $email->get('bcc'),
  237 |             'replyTo' => $email->get('replyTo'),
  238 |             'name' => $email->get(Field::NAME),
  239 |             'dateSent' => $email->get('dateSent'),
  240 |             'body' => $email->get('body'),
  241 |             'bodyPlain' => $email->get('bodyPlain'),
  242 |             'parentType' => $email->get('parentType'),
  243 |             'parentId' => $email->get('parentId'),
  244 |             'isHtml' => $email->get('isHtml'),
  245 |             'messageId' => $email->get('messageId'),
  246 |             'fromString' => $email->get('fromString'),
  247 |             'replyToString' => $email->get('replyToString'),
  248 |         ]);
  249 |     }
  250 | 
  251 |     private function processEmailWithParent(Email $email): void
  252 |     {
  253 |         $parentType = $email->get(Field::PARENT . 'Type');
  254 |         $parentId = $email->get(Field::PARENT . 'Id');
  255 | 
  256 |         if (!$parentId || !$parentType) {
  257 |             return;
  258 |         }
  259 | 
  260 |         $emailKeepParentTeamsEntityList = $this->config->get('emailKeepParentTeamsEntityList') ?? [];
  261 | 
  262 |         if (
  263 |             !in_array($parentType, $emailKeepParentTeamsEntityList) ||
  264 |             !$this->entityManager->hasRepository($parentType)
  265 |         ) {
  266 |             return;
  267 |         }
  268 | 
  269 |         $parent = $email->getParent();
  270 | 
  271 |         if (!$parent) {
  272 |             return;
  273 |         }
  274 | 
  275 |         if (!$parent instanceof CoreEntity) {
  276 |             return;
  277 |         }
  278 | 
  279 |         foreach ($parent->getLinkMultipleIdList(Field::TEAMS) as $parentTeamId) {
  280 |             $email->addTeamId($parentTeamId);
  281 |         }
  282 |     }
  283 | 
  284 |     private function findDuplicate(Email $email, Message $message): ?Email
  285 |     {
  286 |         return $this->duplicateFinder->find($email, $message);
  287 |     }
  288 | 
  289 |     private function processDuplicate(Email $email, Data $data, ?string $groupFolderId): void
  290 |     {
  291 |         $assignedUserId = $data->getAssignedUserId();
  292 | 
  293 |         if ($email->getStatus() === Email::STATUS_ARCHIVED) {
  294 |             $this->getEmailRepository()->loadFromField($email);
  295 |             $this->getEmailRepository()->loadToField($email);
  296 |         }
  297 | 
  298 |         $fetchedTeamIds = $email->getTeams()->getIdList();
  299 |         $fetchedUserIds = $email->getUsers()->getIdList();
  300 |         $fetchedAssignedUserIds = $email->getAssignedUsers()->getIdList();
  301 | 
  302 |         $email->setLinkMultipleIdList('users', []);
  303 |         $email->setLinkMultipleIdList(Field::TEAMS, []);
  304 |         $email->setLinkMultipleIdList(Field::ASSIGNED_USERS, []);
  305 | 
  306 |         $processNoteAcl = false;
  307 | 
  308 |         if ($assignedUserId) {
  309 |             if (!in_array($assignedUserId, $fetchedUserIds)) {
  310 |                 $processNoteAcl = true;
  311 | 
  312 |                 $email->addUserId($assignedUserId);
  313 |             }
  314 | 
  315 |             if (!in_array($assignedUserId, $fetchedAssignedUserIds)) {
  316 |                 $email->addAssignedUserId($assignedUserId);
  317 |             }
  318 |         }
  319 | 
  320 |         foreach ($data->getUserIdList() as $uId) {
  321 |             if (!in_array($uId, $fetchedUserIds)) {
  322 |                 $processNoteAcl = true;
  323 | 
  324 |                 $email->addUserId($uId);
  325 |             }
  326 |         }
  327 | 
  328 |         foreach ($data->getFolderData() as $uId => $folderId) {
  329 |             if (!in_array($uId, $fetchedUserIds)) {
  330 |                 $email->setUserColumnFolderId($uId, $folderId);
  331 | 
  332 |                 continue;
  333 |             }
  334 | 
  335 |             // Can cause skip-notification bypass. @todo Revise.
  336 |             $this->entityManager
  337 |                 ->getRelation($email, 'users')
  338 |                 ->updateColumnsById($uId, [Email::USERS_COLUMN_FOLDER_ID => $folderId]);
  339 |         }
  340 | 
  341 |         $email->set('isBeingImported', true);
  342 | 
  343 |         $this->getEmailRepository()->applyUsersFilters($email);
  344 | 
  345 |         if ($groupFolderId && !$email->getGroupFolder()) {
  346 |             $this->relateWithGroupFolder($email, $groupFolderId);
  347 | 
  348 |             $addedFromFolder = $this->applyGroupFolder(
  349 |                 $email,
  350 |                 $groupFolderId,
  351 |                 $fetchedUserIds,
  352 |                 $fetchedTeamIds
  353 |             );
  354 | 
  355 |             if ($addedFromFolder) {
  356 |                 $processNoteAcl = true;
  357 |             }
  358 |         }
  359 | 
  360 |         foreach ($data->getTeamIdList() as $teamId) {
  361 |             if (!in_array($teamId, $fetchedTeamIds)) {
  362 |                 $processNoteAcl = true;
  363 | 
  364 |                 $email->addTeamId($teamId);
  365 |             }
  366 |         }
  367 | 
  368 |         $saverParams = SaverParams::create()->withRawOptions([
  369 |             'skipLinkMultipleRemove' => true,
  370 |             'skipLinkMultipleUpdate' => true,
  371 |         ]);
  372 | 
  373 |         $this->linkMultipleSaver->process($email, 'users', $saverParams);
  374 |         $this->linkMultipleSaver->process($email, Field::ASSIGNED_USERS, $saverParams);
  375 |         $this->linkMultipleSaver->process($email, Field::TEAMS, $saverParams);
  376 | 
  377 |         if ($this->notificationsEnabled()) {
  378 |             $notificatorParams = AssignmentNotificatorParams::create()
  379 |                 ->withRawOptions([Email::SAVE_OPTION_IS_BEING_IMPORTED => true]);
  380 | 
  381 |             $this->notificator->process($email, $notificatorParams);
  382 |         }
  383 | 
  384 |         $email->set('isBeingImported', false);
  385 |         $email->clear('teamsIds');
  386 |         $email->clear('usersIds');
  387 |         $email->clear('assignedUsersIds');
  388 | 
  389 |         $email->setAsFetched();
  390 | 
  391 |         if ($email->getParentType() && $processNoteAcl) {
  392 |             $this->scheduleAclJob($email);
  393 |         }
  394 |     }
  395 | 
  396 |     private function notificationsEnabled(): bool
  397 |     {
  398 |         return in_array(
  399 |             Email::ENTITY_TYPE,
  400 |             $this->config->get('assignmentNotificationsEntityList') ?? []
  401 |         );
  402 |     }
  403 | 
  404 |     private function getSubject(Parser $parser, Message $message): string
  405 |     {
  406 |         $subject = '';
  407 | 
  408 |         if ($parser->hasHeader($message, 'subject')) {
  409 |             $subject = $parser->getHeader($message, 'subject');
  410 |         }
  411 | 
  412 |         if (!empty($subject) && is_string($subject)) {
  413 |             $subject = trim($subject);
  414 |         }
  415 | 
  416 |         if ($subject !== '0' && empty($subject)) {
  417 |             $subject = '(No Subject)';
  418 |         }
  419 | 
  420 |         if (strlen($subject) > self::SUBJECT_MAX_LENGTH) {
  421 |             $subject = substr($subject, 0, self::SUBJECT_MAX_LENGTH);
  422 |         }
  423 | 
  424 |         return $subject;
  425 |     }
  426 | 
  427 |     private function setFromStrings(Parser $parser, Message $message, Email $email): void
  428 |     {
  429 |         $fromAddressData = $parser->getAddressData($message, 'from');
  430 | 
  431 |         if ($fromAddressData) {
  432 |             $namePart = ($fromAddressData->name ? ($fromAddressData->name . ' ') : '');
  433 | 
  434 |             $email->set('fromString', "$namePart<$fromAddressData->address>");
  435 |         }
  436 | 
  437 |         $replyToData = $parser->getAddressData($message, 'reply-To');
  438 | 
  439 |         if ($replyToData) {
  440 |             $namePart = ($replyToData->name ? ($replyToData->name . ' ') : '');
  441 | 
  442 |             $email->set('replyToString', "$namePart<$replyToData->address>");
  443 |         }
  444 |     }
  445 | 
  446 |     private function setAddresses(Parser $parser, Message $message, Email $email): void
  447 |     {
  448 |         $from = $parser->getAddressList($message, 'from');
  449 |         $to = $parser->getAddressList($message, 'to');
  450 |         $cc = $parser->getAddressList($message, 'cc');
  451 |         $replyTo = $parser->getAddressList($message, 'reply-To');
  452 | 
  453 |         $email->setFromAddress($from[0] ?? null);
  454 |         $email->setToAddressList($to);
  455 |         $email->setCcAddressList($cc);
  456 |         $email->setReplyToAddressList($replyTo);
  457 | 
  458 |         $email->set('addressNameMap', $parser->getAddressNameMap($message));
  459 |     }
  460 | 
  461 |     /**
  462 |      * @return bool True if an email is system.
  463 |      */
  464 |     private function processMessageId(Parser $parser, Message $message, Email $email): bool
  465 |     {
  466 |         if (!$parser->hasHeader($message, 'message-Id')) {
  467 |             return false;
  468 |         }
  469 | 
  470 |         $messageId = $parser->getMessageId($message);
  471 | 
  472 |         if (!$messageId) {
  473 |             return false;
  474 |         }
  475 | 
  476 |         $email->setMessageId($messageId);
  477 | 
  478 |         if ($parser->hasHeader($message, 'delivered-To')) {
  479 |             $deliveredTo = $parser->getHeader($message, 'delivered-To') ?? '';
  480 | 
  481 |             $email->set('messageIdInternal', "$messageId-$deliveredTo");
  482 |         }
  483 | 
  484 |         if (stripos($messageId, '@espo-system') !== false) {
  485 |             return true;
  486 |         }
  487 | 
  488 |         return false;
  489 |     }
  490 | 
  491 |     private function processDate(Parser $parser, Message $message, Email $email): void
  492 |     {
  493 |         if (!$parser->hasHeader($message, 'date')) {
  494 |             return;
  495 |         }
  496 | 
  497 |         $dateString = $parser->getHeader($message, 'date') ?? 'now';
  498 | 
  499 |         try {
  500 |             $dateSent = DateTimeField::fromDateTime(new DateTime($dateString));
  501 |         } catch (Exception) {
  502 |             return;
  503 |         }
  504 | 
  505 |         $email->setDateSent($dateSent);
  506 |     }
  507 | 
  508 |     private function processDeliveryDate(Parser $parser, Message $message, Email $email): void
  509 |     {
  510 |         if (!$parser->hasHeader($message, 'delivery-Date')) {
  511 |             return;
  512 |         }
  513 | 
  514 |         $dateString = $parser->getHeader($message, 'delivery-Date') ?? 'now';
  515 | 
  516 |         try {
  517 |             $deliveryDate = DateTimeField::fromDateTime(new DateTime($dateString));
  518 |         } catch (Exception) {
  519 |             return;
  520 |         }
  521 | 
  522 |         $email->setDeliveryDate($deliveryDate);
  523 |     }
  524 | 
  525 |     private function processInReplyTo(Parser $parser, Message $message, Email $email): void
  526 |     {
  527 |         if (!$parser->hasHeader($message, 'in-Reply-To')) {
  528 |             return;
  529 |         }
  530 | 
  531 |         $stringValue = $parser->getHeader($message, 'in-Reply-To');
  532 | 
  533 |         if (!$stringValue) {
  534 |             return;
  535 |         }
  536 | 
  537 |         $values = explode(' ', $stringValue);
  538 | 
  539 |         $inReplyTo = $values[0] ?? null;
  540 | 
  541 |         if (!$inReplyTo) {
  542 |             return;
  543 |         }
  544 | 
  545 |         if ($inReplyTo[0] !== '<') {
  546 |             $inReplyTo = "<$inReplyTo>";
  547 |         }
  548 | 
  549 |         $replied = $this->entityManager
  550 |             ->getRDBRepositoryByClass(Email::class)
  551 |             ->where(['messageId' => $inReplyTo])
  552 |             ->findOne();
  553 | 
  554 |         if (!$replied) {
  555 |             return;
  556 |         }
  557 | 
  558 |         $email->setReplied($replied);
  559 | 
  560 |         foreach ($replied->getTeams()->getIdList() as $teamId) {
  561 |             $email->addTeamId($teamId);
  562 |         }
  563 |     }
  564 | 
  565 |     /**
  566 |      * @param iterable<EmailFilter> $filterList
  567 |      * @return bool True if to skip.
  568 |      */
  569 |     private function processFilters(Email $email, iterable $filterList, bool $skipBody = false): bool
  570 |     {
  571 |         $matchedFilter = $this->filtersMatcher->findMatch($email, $filterList, $skipBody);
  572 | 
  573 |         if (!$matchedFilter) {
  574 |             return false;
  575 |         }
  576 | 
  577 |         if ($matchedFilter->getAction() === EmailFilter::ACTION_SKIP) {
  578 |             return true;
  579 |         }
  580 | 
  581 |         if (
  582 |             $matchedFilter->getAction() === EmailFilter::ACTION_MOVE_TO_GROUP_FOLDER &&
  583 |             $matchedFilter->getGroupEmailFolderId()
  584 |         ) {
  585 |             $this->applyGroupFolder($email, $matchedFilter->getGroupEmailFolderId());
  586 |         }
  587 | 
  588 |         return false;
  589 |     }
  590 | 
  591 |     private function processFinalTransactionalSave(Email $email): void
  592 |     {
  593 |         $this->entityManager->getTransactionManager()->start();
  594 | 
  595 |         $this->entityManager
  596 |             ->getRDBRepositoryByClass(Email::class)
  597 |             ->forUpdate()
  598 |             ->where([Attribute::ID => $email->getId()])
  599 |             ->findOne();
  600 | 
  601 |         $this->entityManager->saveEntity($email, [Email::SAVE_OPTION_IS_BEING_IMPORTED => true]);
  602 | 
  603 |         $this->entityManager->getTransactionManager()->commit();
  604 |     }
  605 | 
  606 |     /**
  607 |      * @param Attachment[] $inlineAttachmentList
  608 |      */
  609 |     private function processAttachmentSave(array $inlineAttachmentList, Email $email): void
  610 |     {
  611 |         foreach ($inlineAttachmentList as $attachment) {
  612 |             $attachment->setTargetField('body');
  613 |             $attachment->setRelated(LinkParent::createFromEntity($email));
  614 | 
  615 |             $this->entityManager->saveEntity($attachment);
  616 |         }
  617 |     }
  618 | 
  619 |     private function getParser(Message $message): Parser
  620 |     {
  621 |         return $message instanceof MessageWrapper ?
  622 |             ($message->getParser() ?? $this->parserFactory->create()) :
  623 |             $this->parserFactory->create();
  624 |     }
  625 | 
  626 |     private function getEmailRepository(): EmailRepository
  627 |     {
  628 |         /** @var EmailRepository */
  629 |         return $this->entityManager->getRDBRepositoryByClass(Email::class);
  630 |     }
  631 | 
  632 |     private function relateWithGroupFolder(Email $email, string $groupFolderId): void
  633 |     {
  634 |         $this->entityManager
  635 |             ->getRelation($email, 'groupFolder')
  636 |             ->relateById($groupFolderId);
  637 |     }
  638 | 
  639 |     /**
  640 |      * @param string[] $fetchedUserIds
  641 |      * @param string[] $fetchedTeamIds
  642 |      */
  643 |     private function applyGroupFolder(
  644 |         Email $email,
  645 |         string $groupFolderId,
  646 |         array $fetchedUserIds = [],
  647 |         array $fetchedTeamIds = [],
  648 |     ): bool {
  649 | 
  650 |         $email->setGroupFolderId($groupFolderId);
  651 | 
  652 |         $groupFolder = $this->entityManager
  653 |             ->getRDBRepositoryByClass(GroupEmailFolder::class)
  654 |             ->getById($groupFolderId);
  655 | 
  656 |         if (!$groupFolder || !$groupFolder->getTeams()->getCount()) {
  657 |             return false;
  658 |         }
  659 | 
  660 |         $added = false;
  661 | 
  662 |         foreach ($groupFolder->getTeams()->getIdList() as $teamId) {
  663 |             if (!in_array($teamId, $fetchedTeamIds)) {
  664 |                 $added = true;
  665 | 
  666 |                 $email->addTeamId($teamId);
  667 |             }
  668 |         }
  669 | 
  670 |         $users = $this->entityManager
  671 |             ->getRDBRepositoryByClass(User::class)
  672 |             ->select([Attribute::ID])
  673 |             ->where([
  674 |                 'type' => [User::TYPE_REGULAR, User::TYPE_ADMIN],
  675 |                 'isActive' => true,
  676 |                 Attribute::ID . '!=' => $fetchedUserIds,
  677 |             ])
  678 |             ->where(
  679 |                 Condition::in(
  680 |                     Expression::column(Attribute::ID),
  681 |                     SelectBuilder::create()
  682 |                         ->from(Team::RELATIONSHIP_TEAM_USER)
  683 |                         ->select('userId')
  684 |                         ->where(['teamId' => $groupFolder->getTeams()->getIdList()])
  685 |                         ->build()
  686 |                 )
  687 |             )
  688 |             ->find();
  689 | 
  690 |         foreach ($users as $user) {
  691 |             $added = true;
  692 | 
  693 |             $email->addUserId($user->getId());
  694 |         }
  695 | 
  696 |         return $added;
  697 |     }
  698 | 
  699 |     private function scheduleAclJob(Email $email): void
  700 |     {
  701 |         // Need to update acl fields (users and teams)
  702 |         // of notes related to the duplicate email.
  703 |         // To grant access to the user who received the email.
  704 | 
  705 |         $dt = new DateTime();
  706 |         $dt->modify('+' . self::PROCESS_ACL_DELAY_PERIOD);
  707 | 
  708 |         $this->jobSchedulerFactory
  709 |             ->create()
  710 |             ->setClassName(ProcessNoteAcl::class)
  711 |             ->setData(
  712 |                 JobData::create(['notify' => true])
  713 |                     ->withTargetId($email->getId())
  714 |                     ->withTargetType(Email::ENTITY_TYPE)
  715 |             )
  716 |             ->setQueue(QueueName::Q1)
  717 |             ->setTime($dt)
  718 |             ->schedule();
  719 |     }
  720 | }
===== END FILE: application/Espo/Core/Mail/Importer/DefaultImporter.php =====

===== FILE: application/Espo/Core/WebSocket/Pusher.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\WebSocket;
   31 | 
   32 | use GuzzleHttp\Psr7\Query;
   33 | 
   34 | use Psr\Http\Message\RequestInterface;
   35 | use Ratchet\ConnectionInterface;
   36 | use Ratchet\Wamp\Topic;
   37 | use Ratchet\Wamp\WampConnection;
   38 | use Ratchet\Wamp\WampServerInterface;
   39 | 
   40 | use Symfony\Component\Process\PhpExecutableFinder;
   41 | 
   42 | use Exception;
   43 | use RuntimeException;
   44 | 
   45 | class Pusher implements WampServerInterface
   46 | {
   47 |     /** @var string[] */
   48 |     private $categoryList;
   49 |     /** @var array<string, array<string, mixed>> */
   50 |     protected $categoriesData;
   51 |     protected bool $isDebugMode = false;
   52 |     /** @var array<string, string> */
   53 |     protected $connectionIdUserIdMap = [];
   54 |     /** @var array<string, string[]> */
   55 |     protected $userIdConnectionIdListMap = [];
   56 |     /** @var array<string, string[]> */
   57 |     protected $connectionIdTopicIdListMap = [];
   58 |     /** @var array<string, ConnectionInterface> */
   59 |     protected $connections = [];
   60 |     /** @var array<string, Topic<object>> */
   61 |     protected $topicHash = [];
   62 |     private string $phpExecutablePath;
   63 | 
   64 |     /**
   65 |      * @param array<string, array<string, mixed>> $categoriesData
   66 |      */
   67 |     public function __construct(
   68 |         array $categoriesData = [],
   69 |         ?string $phpExecutablePath = null,
   70 |         bool $isDebugMode = false
   71 |     ) {
   72 |         $this->categoryList = array_keys($categoriesData);
   73 |         $this->categoriesData = $categoriesData;
   74 | 
   75 |         if (!$phpExecutablePath) {
   76 |             $phpExecutablePath = (new PhpExecutableFinder)->find() ?: null;
   77 |         }
   78 | 
   79 |         if (!$phpExecutablePath) {
   80 |             if ($isDebugMode) {
   81 |                 $this->log("Error: No php-executable-path.");
   82 |             }
   83 | 
   84 |             throw new RuntimeException("No php-executable-path.");
   85 |         }
   86 | 
   87 |         $this->phpExecutablePath = $phpExecutablePath;
   88 |         $this->isDebugMode = $isDebugMode;
   89 |     }
   90 | 
   91 |     /**
   92 |      * @param Topic<object> $topic
   93 |      * @return void
   94 |      */
   95 |     public function onSubscribe(ConnectionInterface $conn, $topic)
   96 |     {
   97 |         $topicId = $topic->getId();
   98 | 
   99 |         if (!$topicId) {
  100 |             return;
  101 |         }
  102 | 
  103 |         if (!$this->isTopicAllowed($topicId)) {
  104 |             return;
  105 |         }
  106 | 
  107 |         /** @var string $connectionId */
  108 |         $connectionId = $conn->resourceId ?? throw new RuntimeException();
  109 | 
  110 |         $userId = $this->getUserIdByConnection($conn);
  111 | 
  112 |         if (!$userId) {
  113 |             return;
  114 |         }
  115 | 
  116 |         if (!isset($this->connectionIdTopicIdListMap[$connectionId])) {
  117 |             $this->connectionIdTopicIdListMap[$connectionId] = [];
  118 |         }
  119 | 
  120 |         $checkCommand = $this->getAccessCheckCommandForTopic($conn, $topic);
  121 | 
  122 |         if ($checkCommand) {
  123 |             $checkResult = shell_exec($checkCommand);
  124 | 
  125 |             if ($checkResult !== 'true') {
  126 |                 if ($this->isDebugMode) {
  127 |                     $this->log("$connectionId: check access failed for topic $topicId for user $userId");
  128 |                 }
  129 | 
  130 |                 return;
  131 |             }
  132 | 
  133 |             if ($this->isDebugMode) {
  134 |                 $this->log("$connectionId: check access succeed for topic $topicId for user $userId");
  135 |             }
  136 |         }
  137 | 
  138 |         if (!in_array($topicId, $this->connectionIdTopicIdListMap[$connectionId])) {
  139 |             if ($this->isDebugMode) {
  140 |                 $this->log("$connectionId: add topic $topicId for user $userId");
  141 |             }
  142 | 
  143 |             $this->connectionIdTopicIdListMap[$connectionId][] = $topicId;
  144 |         }
  145 | 
  146 |         $this->topicHash[$topicId] = $topic;
  147 |     }
  148 | 
  149 |     /**
  150 |      * @param Topic<object> $topic
  151 |      * @return void
  152 |      */
  153 |     public function onUnSubscribe(ConnectionInterface $conn, $topic)
  154 |     {
  155 |         $topicId = $topic->getId();
  156 | 
  157 |         if (!$topicId) {
  158 |             return;
  159 |         }
  160 | 
  161 |         if (!$this->isTopicAllowed($topicId)) {
  162 |             return;
  163 |         }
  164 | 
  165 |         /** @var string $connectionId */
  166 |         $connectionId = $conn->resourceId ?? throw new RuntimeException();
  167 | 
  168 |         $userId = $this->getUserIdByConnection($conn);
  169 | 
  170 |         if (!$userId) {
  171 |             return;
  172 |         }
  173 | 
  174 |         if (!isset($this->connectionIdTopicIdListMap[$connectionId])) {
  175 |             return;
  176 |         }
  177 | 
  178 |         $index = array_search($topicId, $this->connectionIdTopicIdListMap[$connectionId]);
  179 | 
  180 |         if ($index === false) {
  181 |             return;
  182 |         }
  183 | 
  184 |         if ($this->isDebugMode) {
  185 |             $this->log("$connectionId: remove topic $topicId for user $userId");
  186 |         }
  187 | 
  188 |         unset($this->connectionIdTopicIdListMap[$connectionId][$index]);
  189 | 
  190 |         $this->connectionIdTopicIdListMap[$connectionId] =
  191 |             array_values($this->connectionIdTopicIdListMap[$connectionId]);
  192 |     }
  193 | 
  194 |     /**
  195 |      * @return array<string, mixed>
  196 |      */
  197 |     private function getCategoryData(string $topicId): array
  198 |     {
  199 |         $arr = explode('.', $topicId);
  200 | 
  201 |         $category = $arr[0];
  202 | 
  203 |         if (array_key_exists($category, $this->categoriesData)) {
  204 |             $data = $this->categoriesData[$category];
  205 |         } else if (array_key_exists($topicId, $this->categoriesData)) {
  206 |             $data = $this->categoriesData[$topicId];
  207 |         } else {
  208 |             $data = [];
  209 |         }
  210 | 
  211 |         return $data;
  212 |     }
  213 | 
  214 |     /**
  215 |      * @return array<string, mixed>
  216 |      */
  217 |     private function getParamsFromTopicId(string $topicId): array
  218 |     {
  219 |         $arr = explode('.', $topicId);
  220 | 
  221 |         $data = $this->getCategoryData($topicId);
  222 | 
  223 |         $params = [];
  224 | 
  225 |         if (array_key_exists('paramList', $data)) {
  226 |             foreach ($data['paramList'] as $i => $item) {
  227 |                 /** @var string $item */
  228 | 
  229 |                 if (isset($arr[$i + 1])) {
  230 |                     $params[$item] = $arr[$i + 1];
  231 |                 } else {
  232 |                     $params[$item] = '';
  233 |                 }
  234 |             }
  235 |         }
  236 | 
  237 |         return $params;
  238 |     }
  239 | 
  240 |     /**
  241 |      * @param Topic<object> $topic
  242 |      */
  243 |     private function getAccessCheckCommandForTopic(ConnectionInterface $conn, $topic): ?string
  244 |     {
  245 |         $topicId = $topic->getId();
  246 | 
  247 |         $params = $this->getParamsFromTopicId($topicId);
  248 |         $params['userId'] = $this->getUserIdByConnection($conn);
  249 | 
  250 |         if (!$params['userId']) {
  251 |             $conn->close();
  252 | 
  253 |             return null;
  254 |         }
  255 | 
  256 |         $data = $this->getCategoryData($topic->getId());
  257 | 
  258 |         if (!array_key_exists('accessCheckCommand', $data)) {
  259 |             return null;
  260 |         }
  261 | 
  262 |         $command = $this->phpExecutablePath . " command.php " . $data['accessCheckCommand'];
  263 | 
  264 |         foreach ($params as $key => $value) {
  265 |             $command = str_replace(
  266 |                 ':' . $key,
  267 |                 escapeshellarg($value),
  268 |                 $command
  269 |             );
  270 |         }
  271 | 
  272 |         return $command;
  273 |     }
  274 | 
  275 |     /**
  276 |      * @param string $topicId
  277 |      * @return bool
  278 |      */
  279 |     private function isTopicAllowed($topicId)
  280 |     {
  281 |         [$category] = explode('.', $topicId);
  282 | 
  283 |         return in_array($topicId, $this->categoryList) || in_array($category, $this->categoryList);
  284 |     }
  285 | 
  286 |     /**
  287 |      * @param string $userId
  288 |      * @return string[]
  289 |      */
  290 |     private function getConnectionIdListByUserId($userId)
  291 |     {
  292 |         if (!isset($this->userIdConnectionIdListMap[$userId])) {
  293 |             return [];
  294 |         }
  295 | 
  296 |         return $this->userIdConnectionIdListMap[$userId];
  297 |     }
  298 | 
  299 |     /**
  300 |      * @return ?string
  301 |      */
  302 |     private function getUserIdByConnection(ConnectionInterface $conn)
  303 |     {
  304 |         $connectionId = $conn->resourceId ?? '';
  305 | 
  306 |         if (!isset($this->connectionIdUserIdMap[$connectionId])) {
  307 |             return null;
  308 |         }
  309 | 
  310 |         return $this->connectionIdUserIdMap[$connectionId];
  311 |     }
  312 | 
  313 |     /**
  314 |      * @param string $userId
  315 |      * @return void
  316 |      */
  317 |     private function subscribeUser(ConnectionInterface $conn, $userId)
  318 |     {
  319 |         /** @var string $resourceId */
  320 |         $resourceId = $conn->resourceId ?? '';
  321 | 
  322 |         $this->connectionIdUserIdMap[$resourceId] = $userId;
  323 | 
  324 |         if (!isset($this->userIdConnectionIdListMap[$userId])) {
  325 |             $this->userIdConnectionIdListMap[$userId] = [];
  326 |         }
  327 | 
  328 |         if (!in_array($resourceId, $this->userIdConnectionIdListMap[$userId])) {
  329 |             $this->userIdConnectionIdListMap[$userId][] = $resourceId;
  330 |         }
  331 | 
  332 |         $this->connections[$resourceId] = $conn;
  333 | 
  334 |         if ($this->isDebugMode) {
  335 |             $this->log("$resourceId: user $userId subscribed");
  336 |         }
  337 |     }
  338 | 
  339 |     /**
  340 |      * @param string $userId
  341 |      * @return void
  342 |      */
  343 |     private function unsubscribeUser(ConnectionInterface $conn, $userId)
  344 |     {
  345 |         $resourceId = $conn->resourceId ?? '';
  346 | 
  347 |         unset($this->connectionIdUserIdMap[$resourceId]);
  348 | 
  349 |         if (isset($this->userIdConnectionIdListMap[$userId])) {
  350 |             $index = array_search($resourceId, $this->userIdConnectionIdListMap[$userId]);
  351 | 
  352 |             if ($index !== false) {
  353 |                 unset($this->userIdConnectionIdListMap[$userId][$index]);
  354 |                 $this->userIdConnectionIdListMap[$userId] = array_values($this->userIdConnectionIdListMap[$userId]);
  355 |             }
  356 |         }
  357 | 
  358 |         if ($this->isDebugMode) {
  359 |             $this->log("$resourceId: user $userId unsubscribed");
  360 |         }
  361 |     }
  362 | 
  363 |     /**
  364 |      * @return void
  365 |      */
  366 |     public function onOpen(ConnectionInterface $conn)
  367 |     {
  368 |         if ($this->isDebugMode) {
  369 |             $resourceId = $conn->resourceId ?? '';
  370 | 
  371 |             $this->log("$resourceId: open");
  372 |         }
  373 | 
  374 |         /** @var RequestInterface $httpRequest */
  375 |         $httpRequest = $conn->httpRequest ?? throw new RuntimeException();
  376 | 
  377 |         $query = $httpRequest->getUri()->getQuery();
  378 | 
  379 |         $params = Query::parse($query ?: '');
  380 | 
  381 |         if (empty($params['userId']) || empty($params['authToken'])) {
  382 |             $this->closeConnection($conn);
  383 | 
  384 |             return;
  385 |         }
  386 | 
  387 |         $authToken = preg_replace('/[^a-zA-Z0-9\-]+/', '', $params['authToken']);
  388 |         $userId = preg_replace('/[^a-zA-Z0-9\-]+/', '', $params['userId']);
  389 | 
  390 |         $result = $this->getUserIdByAuthToken($authToken);
  391 | 
  392 |         if (empty($result)) {
  393 |             $this->closeConnection($conn);
  394 | 
  395 |             return;
  396 |         }
  397 | 
  398 |         if ($result !== $userId) {
  399 |             $this->closeConnection($conn);
  400 | 
  401 |             return;
  402 |         }
  403 | 
  404 |         $this->subscribeUser($conn, $userId);
  405 |     }
  406 | 
  407 |     /**
  408 |      * @param string $authToken
  409 |      * @return string
  410 |      */
  411 |     private function getUserIdByAuthToken($authToken)
  412 |     {
  413 |         /** @var string|null|false $result */
  414 |         $result = shell_exec($this->phpExecutablePath . " command.php AuthTokenCheck " . $authToken);
  415 | 
  416 |         if ($result === null || $result === false) {
  417 |             return '';
  418 |         }
  419 | 
  420 |         return $result;
  421 |     }
  422 | 
  423 |     /**
  424 |      * @return void
  425 |      */
  426 |     private function closeConnection(ConnectionInterface $conn)
  427 |     {
  428 |         $userId = $this->getUserIdByConnection($conn);
  429 | 
  430 |         if ($userId) {
  431 |             $this->unsubscribeUser($conn, $userId);
  432 |         }
  433 | 
  434 |         $conn->close();
  435 |     }
  436 | 
  437 |     /**
  438 |      * @return void
  439 |      */
  440 |     public function onClose(ConnectionInterface $conn)
  441 |     {
  442 |         $connectionId = $conn->resourceId ?? '';
  443 | 
  444 |         if ($this->isDebugMode) {
  445 |             $this->log("$connectionId: close");
  446 |         }
  447 | 
  448 |         $userId = $this->getUserIdByConnection($conn);
  449 | 
  450 |         if ($userId) {
  451 |             $this->unsubscribeUser($conn, $userId);
  452 |         }
  453 | 
  454 |         unset($this->connections[$connectionId]);
  455 |     }
  456 | 
  457 |     /**
  458 |      * @param string $id
  459 |      * @param Topic<object> $topic
  460 |      * @param array<string, mixed> $params
  461 |      * @return void
  462 |      */
  463 |     public function onCall(ConnectionInterface $conn, $id, $topic, array $params)
  464 |     {
  465 |         if (!method_exists($conn, 'callError')) {
  466 |             return;
  467 |         }
  468 | 
  469 |         $conn->callError($id, $topic, 'You are not allowed to make calls')
  470 |             ->close();
  471 |     }
  472 | 
  473 |     /**
  474 |      * @param Topic<object> $topic
  475 |      * @param string $event
  476 |      * @param array<int|string, mixed> $exclude
  477 |      * @param array<int|string, mixed> $eligible
  478 |      * @return void
  479 |      */
  480 |     public function onPublish(ConnectionInterface $conn, $topic, $event, array $exclude, array $eligible)
  481 |     {
  482 |         $topicId = $topic->getId();
  483 | 
  484 |         if ($topicId === '') {
  485 |             return;
  486 |         }
  487 | 
  488 |         $conn->close();
  489 |     }
  490 | 
  491 |     /**
  492 |      * @return void
  493 |      */
  494 |     public function onError(ConnectionInterface $conn, Exception $e)
  495 |     {
  496 |     }
  497 | 
  498 |     public function onMessageReceive(string $message): void
  499 |     {
  500 |         $data = json_decode($message);
  501 | 
  502 |         if (!property_exists($data, 'topicId')) {
  503 |             return;
  504 |         }
  505 | 
  506 |         $userId = $data->userId ?? null;
  507 |         $topicId = $data->topicId ?? null;
  508 | 
  509 |         if (!$topicId) {
  510 |             return;
  511 |         }
  512 | 
  513 |         if (!$this->isTopicAllowed($topicId)) {
  514 |             return;
  515 |         }
  516 | 
  517 |         if ($userId) {
  518 |             foreach ($this->getConnectionIdListByUserId($userId) as $connectionId) {
  519 |                 if (!isset($this->connections[$connectionId])) {
  520 |                     continue;
  521 |                 }
  522 | 
  523 |                 if (!isset($this->connectionIdTopicIdListMap[$connectionId])) {
  524 |                     continue;
  525 |                 }
  526 | 
  527 |                 /** @var WampConnection $connection */
  528 |                 $connection = $this->connections[$connectionId];
  529 | 
  530 |                 if (in_array($topicId, $this->connectionIdTopicIdListMap[$connectionId])) {
  531 |                     if ($this->isDebugMode) {
  532 |                         $this->log("send $topicId for connection $connectionId");
  533 |                     }
  534 | 
  535 |                     $connection->event($topicId, $data);
  536 |                 }
  537 |             }
  538 | 
  539 |             if ($this->isDebugMode) {
  540 |                 $this->log("message $topicId for user $userId");
  541 |             }
  542 | 
  543 |             return;
  544 |         }
  545 | 
  546 |         $topic = $this->topicHash[$topicId] ?? null;
  547 | 
  548 |         if ($topic) {
  549 |             $topic->broadcast($data);
  550 | 
  551 |             if ($this->isDebugMode) {
  552 |                 $this->log("send $topicId to all");
  553 |             }
  554 |         }
  555 | 
  556 |         if ($this->isDebugMode) {
  557 |             $this->log("message $topicId for all");
  558 |         }
  559 |     }
  560 | 
  561 |     private function log(string $msg): void
  562 |     {
  563 |         echo "[" . date('Y-m-d H:i:s') . "] " . $msg . "\n";
  564 |     }
  565 | }
===== END FILE: application/Espo/Core/WebSocket/Pusher.php =====

===== FILE: application/Espo/Modules/Crm/EntryPoints/Unsubscribe.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Modules\Crm\EntryPoints;
   31 | 
   32 | use Espo\Core\Utils\Client\ActionRenderer;
   33 | use Espo\Modules\Crm\Tools\MassEmail\UnsubscribeService;
   34 | use Espo\Core\Api\Request;
   35 | use Espo\Core\Api\Response;
   36 | use Espo\Core\EntryPoint\EntryPoint;
   37 | use Espo\Core\EntryPoint\Traits\NoAuth;
   38 | use Espo\Core\Exceptions\BadRequest;
   39 | use Espo\Core\Exceptions\NotFound;
   40 | use Espo\Core\Utils\Metadata;
   41 | 
   42 | /**
   43 |  * @noinspection PhpUnused
   44 |  */
   45 | class Unsubscribe implements EntryPoint
   46 | {
   47 |     use NoAuth;
   48 | 
   49 |     public function __construct(
   50 |         private Metadata $metadata,
   51 |         private ActionRenderer $actionRenderer,
   52 |         private UnsubscribeService $unsubscribeService
   53 |     ) {}
   54 | 
   55 |     /**
   56 |      * @throws BadRequest
   57 |      * @throws NotFound
   58 |      */
   59 |     public function run(Request $request, Response $response): void
   60 |     {
   61 |         $id = $request->getQueryParam('id') ?? null;
   62 |         $emailAddress = $request->getQueryParam('emailAddress') ?? null;
   63 |         $hash = $request->getQueryParam('hash') ?? null;
   64 | 
   65 |         if ($emailAddress && $hash) {
   66 |             $this->processWithHash($response, $emailAddress, $hash);
   67 | 
   68 |             return;
   69 |         }
   70 | 
   71 |         if (!$id) {
   72 |             throw new BadRequest("No id.");
   73 |         }
   74 | 
   75 |         $this->display($response, [
   76 |             'queueItemId' => $id,
   77 |             'isSubscribed' => $this->unsubscribeService->isSubscribed($id),
   78 |         ]);
   79 |     }
   80 | 
   81 |     /**
   82 |      * @param array<string, mixed> $actionData
   83 |      */
   84 |     private function display(Response $response, array $actionData): void
   85 |     {
   86 |         $data = [
   87 |             'actionData' => $actionData,
   88 |             'view' => $this->metadata->get(['clientDefs', 'Campaign', 'unsubscribeView']),
   89 |             'template' => $this->metadata->get(['clientDefs', 'Campaign', 'unsubscribeTemplate']),
   90 |         ];
   91 | 
   92 |         $params = ActionRenderer\Params::create('crm:controllers/unsubscribe', 'unsubscribe', $data);
   93 | 
   94 |         $this->actionRenderer->write($response, $params);
   95 |     }
   96 | 
   97 |     /**
   98 |      * @throws NotFound
   99 |      */
  100 |     private function processWithHash(Response $response, string $emailAddress, string $hash): void
  101 |     {
  102 |         $this->display($response, [
  103 |             'emailAddress' => $emailAddress,
  104 |             'hash' => $hash,
  105 |             'isSubscribed' => $this->unsubscribeService->isSubscribedWithHash($emailAddress, $hash),
  106 |         ]);
  107 |     }
  108 | }
===== END FILE: application/Espo/Modules/Crm/EntryPoints/Unsubscribe.php =====

===== FILE: application/Espo/Core/Utils/Client/ActionRenderer.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Utils\Client;
   31 | 
   32 | use Espo\Core\Api\Response;
   33 | use Espo\Core\Utils\Client\ActionRenderer\Params;
   34 | use Espo\Core\Utils\Json;
   35 | use Espo\Core\Utils\ClientManager;
   36 | 
   37 | /**
   38 |  * Renders a front-end page that executes a controller action. Utilized by entry points.
   39 |  */
   40 | class ActionRenderer
   41 | {
   42 | 
   43 |     public function __construct(private ClientManager $clientManager)
   44 |     {}
   45 | 
   46 |     /**
   47 |      * Writes to a body.
   48 |      */
   49 |     public function write(Response $response, Params $params): void
   50 |     {
   51 |         $body = $this->render(
   52 |             $params->getController(),
   53 |             $params->getAction(),
   54 |             $params->getData(),
   55 |             $params->initAuth(),
   56 |             $params->getScripts(),
   57 |         );
   58 | 
   59 |         $securityParams = new SecurityParams(
   60 |             frameAncestors: $params->getFrameAncestors(),
   61 |         );
   62 | 
   63 |         $this->clientManager->writeHeaders($response, $securityParams);
   64 |         $response->writeBody($body);
   65 |     }
   66 | 
   67 |     /**
   68 |      * @param ?array<string, mixed> $data
   69 |      * @param Script[] $scripts
   70 |      */
   71 |     private function render(
   72 |         string $controller,
   73 |         string $action,
   74 |         ?array $data,
   75 |         bool $initAuth,
   76 |         array $scripts,
   77 |     ): string {
   78 | 
   79 |         $encodedData = Json::encode($data);
   80 | 
   81 |         $initAuthPart = $initAuth ? "app.initAuth();" : '';
   82 | 
   83 |         $script =
   84 |             "
   85 |                 {$initAuthPart}
   86 |                 app.doAction({
   87 |                     controllerClassName: '$controller',
   88 |                     action: '$action',
   89 |                     options: $encodedData,
   90 |                 });
   91 |             ";
   92 | 
   93 |         $params = new RenderParams(
   94 |             runScript: $script,
   95 |             scripts: $scripts,
   96 |         );
   97 | 
   98 |         return $this->clientManager->render($params);
   99 |     }
  100 | }
===== END FILE: application/Espo/Core/Utils/Client/ActionRenderer.php =====

===== FILE: client/src/view-helper.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | /** @module view-helper */
   30 | 
   31 | import {marked} from 'marked';
   32 | import DOMPurify from 'dompurify';
   33 | import Handlebars from 'handlebars';
   34 | 
   35 | /**
   36 |  * A view helper.
   37 |  */
   38 | class ViewHelper {
   39 | 
   40 |     constructor() {
   41 |         this._registerHandlebarsHelpers();
   42 | 
   43 |         /** @private */
   44 |         this.mdBeforeList = [
   45 |             /*{
   46 |                 regex: /```\n?([\s\S]*?)```/g,
   47 |                 value: (s, string) => {
   48 |                     return '```\n' + string.replace(/\\\>/g, '>') + '```';
   49 |                 },
   50 |             },*/
   51 |             {
   52 |                 // Also covers triple-backtick blocks.
   53 |                 regex: /`([\s\S]*?)`/g,
   54 |                 value: (s, string) => {
   55 |                     // noinspection RegExpRedundantEscape
   56 |                     return '`' + string.replace(/\\\</g, '<') + '`';
   57 |                 },
   58 |             },
   59 |         ];
   60 | 
   61 |         marked.setOptions({
   62 |             breaks: true,
   63 |             tables: false,
   64 |         });
   65 | 
   66 |         DOMPurify.addHook('beforeSanitizeAttributes', function (node) {
   67 |             if (node instanceof HTMLAnchorElement) {
   68 |                 if (node.getAttribute('target')) {
   69 |                     node.targetBlank = true;
   70 |                 }
   71 |                 else {
   72 |                     node.targetBlank = false;
   73 |                 }
   74 |             }
   75 | 
   76 |             if (node instanceof HTMLOListElement && node.start && node.start > 99) {
   77 |                 node.removeAttribute('start');
   78 |             }
   79 |         });
   80 | 
   81 |         DOMPurify.addHook('afterSanitizeAttributes', function (node) {
   82 |             if (node instanceof HTMLAnchorElement) {
   83 |                 const href = node.getAttribute('href');
   84 | 
   85 |                 if (href && !href.startsWith('#')) {
   86 |                     node.setAttribute('rel', 'noopener noreferrer');
   87 |                 }
   88 | 
   89 |                 if (node.targetBlank) {
   90 |                     node.setAttribute('target', '_blank');
   91 |                     node.setAttribute('rel', 'noopener noreferrer');
   92 |                 }
   93 |             }
   94 |         });
   95 |     }
   96 | 
   97 |     /**
   98 |      * A layout manager.
   99 |      *
  100 |      * @type {module:layout-manager}
  101 |      */
  102 |     layoutManager = null
  103 | 
  104 |     /**
  105 |      * A config.
  106 |      *
  107 |      * @type {module:models/settings}
  108 |      */
  109 |     settings = null
  110 | 
  111 |     /**
  112 |      * A config.
  113 |      *
  114 |      * @type {module:models/settings}
  115 |      */
  116 |     config = null
  117 | 
  118 |     /**
  119 |      * A current user.
  120 |      *
  121 |      * @type {module:models/user}
  122 |      */
  123 |     user = null
  124 | 
  125 |     /**
  126 |      * A preferences.
  127 |      *
  128 |      * @type {module:models/preferences}
  129 |      */
  130 |     preferences = null
  131 | 
  132 |     /**
  133 |      * An ACL manager.
  134 |      *
  135 |      * @type {module:acl-manager}
  136 |      */
  137 |     acl = null
  138 | 
  139 |     /**
  140 |      * A model factory.
  141 |      *
  142 |      * @type {module:model-factory}
  143 |      */
  144 |     modelFactory = null
  145 | 
  146 |     /**
  147 |      * A collection factory.
  148 |      *
  149 |      * @type {module:collection-factory}
  150 |      */
  151 |     collectionFactory = null
  152 | 
  153 |     /**
  154 |      * A router.
  155 |      *
  156 |      * @type {module:router}
  157 |      */
  158 |     router = null
  159 | 
  160 |     /**
  161 |      * A storage.
  162 |      *
  163 |      * @type {module:storage}
  164 |      */
  165 |     storage = null
  166 | 
  167 |     /**
  168 |      * A session storage.
  169 |      *
  170 |      * @type {module:session-storage}
  171 |      */
  172 |     sessionStorage = null
  173 | 
  174 |     /**
  175 |      * A date-time util.
  176 |      *
  177 |      * @type {module:date-time}
  178 |      */
  179 |     dateTime = null
  180 | 
  181 |     /**
  182 |      * A language.
  183 |      *
  184 |      * @type {module:language}
  185 |      */
  186 |     language = null
  187 | 
  188 |     /**
  189 |      * A metadata.
  190 |      *
  191 |      * @type {module:metadata}
  192 |      */
  193 |     metadata = null
  194 | 
  195 |     /**
  196 |      * A field-manager util.
  197 |      *
  198 |      * @type {module:field-manager}
  199 |      */
  200 |     fieldManager = null
  201 | 
  202 |     /**
  203 |      * A cache.
  204 |      *
  205 |      * @type {module:cache}
  206 |      */
  207 |     cache = null
  208 | 
  209 |     /**
  210 |      * A theme manager.
  211 |      *
  212 |      * @type {module:theme-manager}
  213 |      */
  214 |     themeManager = null
  215 | 
  216 |     /**
  217 |      * A web-socket manager. Null if not enabled.
  218 |      *
  219 |      * @type {?module:web-socket-manager}
  220 |      */
  221 |     webSocketManager = null
  222 | 
  223 |     /**
  224 |      * A number util.
  225 |      *
  226 |      * @type {module:num-util}
  227 |      */
  228 |     numberUtil = null
  229 | 
  230 |     /**
  231 |      * A page-title util.
  232 |      *
  233 |      * @type {module:page-title}
  234 |      */
  235 |     pageTitle = null
  236 | 
  237 |     /**
  238 |      * A broadcast channel.
  239 |      *
  240 |      * @type {?module:broadcast-channel}
  241 |      */
  242 |     broadcastChannel = null
  243 | 
  244 |     /**
  245 |      * A base path.
  246 |      *
  247 |      * @type {string}
  248 |      */
  249 |     basePath = ''
  250 | 
  251 |     /**
  252 |      * Application parameters.
  253 |      *
  254 |      * @type {import('app-params').default|null}
  255 |      */
  256 |     appParams = null
  257 | 
  258 |     /**
  259 |      * @private
  260 |      */
  261 |     _registerHandlebarsHelpers() {
  262 |         Handlebars.registerHelper('img', img => {
  263 |             return new Handlebars.SafeString(`<img src="img/${img}" alt="img">`);
  264 |         });
  265 | 
  266 |         Handlebars.registerHelper('prop', (object, name) => {
  267 |             if (object === undefined) {
  268 |                 console.warn(`Undefined value passed to 'prop' helper.`);
  269 | 
  270 |                 return undefined;
  271 |             }
  272 | 
  273 |             if (name in object) {
  274 |                 return object[name];
  275 |             }
  276 | 
  277 |             return undefined;
  278 |         });
  279 | 
  280 |         Handlebars.registerHelper('var', (name, context, options) => {
  281 |             if (typeof context === 'undefined') {
  282 |                 return null;
  283 |             }
  284 | 
  285 |             let contents = context[name];
  286 | 
  287 |             if (options.hash.trim) {
  288 |                 contents = contents.trim();
  289 |             }
  290 | 
  291 |             return new Handlebars.SafeString(contents);
  292 |         });
  293 | 
  294 |         Handlebars.registerHelper('concat', function (left, right) {
  295 |             return left + right;
  296 |         });
  297 | 
  298 |         Handlebars.registerHelper('ifEqual', function (left, right, options) {
  299 |             // noinspection EqualityComparisonWithCoercionJS
  300 |             if (left == right) {
  301 |                 return options.fn(this);
  302 |             }
  303 | 
  304 |             return options.inverse(this);
  305 |         });
  306 | 
  307 |         Handlebars.registerHelper('ifNotEqual', function (left, right, options) {
  308 |             // noinspection EqualityComparisonWithCoercionJS
  309 |             if (left != right) {
  310 |                 return options.fn(this);
  311 |             }
  312 | 
  313 |             return options.inverse(this);
  314 |         });
  315 | 
  316 |         Handlebars.registerHelper('ifPropEquals', function (object, property, value, options) {
  317 |             // noinspection EqualityComparisonWithCoercionJS
  318 |             if (object[property] == value) {
  319 |                 return options.fn(this);
  320 |             }
  321 | 
  322 |             return options.inverse(this);
  323 |         });
  324 | 
  325 |         Handlebars.registerHelper('ifAttrEquals', function (model, attr, value, options) {
  326 |             // noinspection EqualityComparisonWithCoercionJS
  327 |             if (model.get(attr) == value) {
  328 |                 return options.fn(this);
  329 |             }
  330 | 
  331 |             return options.inverse(this);
  332 |         });
  333 | 
  334 |         Handlebars.registerHelper('ifAttrNotEmpty', function (model, attr, options) {
  335 |             const value = model.get(attr);
  336 | 
  337 |             if (value !== null && typeof value !== 'undefined') {
  338 |                 return options.fn(this);
  339 |             }
  340 | 
  341 |             return options.inverse(this);
  342 |         });
  343 | 
  344 |         Handlebars.registerHelper('get', (model, name) => model.get(name));
  345 | 
  346 |         Handlebars.registerHelper('length', arr => arr.length);
  347 | 
  348 |         Handlebars.registerHelper('translate', (name, options) => {
  349 |             const scope = options.hash.scope || null;
  350 |             const category = options.hash.category || null;
  351 | 
  352 |             if (name === 'null') {
  353 |                 return '';
  354 |             }
  355 | 
  356 |             return this.language.translate(name, category, scope);
  357 |         });
  358 | 
  359 |         Handlebars.registerHelper('dropdownItem', (name, options) => {
  360 |             const scope = options.hash.scope || null;
  361 |             const label = options.hash.label;
  362 |             const labelTranslation = options.hash.labelTranslation;
  363 |             const data = options.hash.data;
  364 |             const hidden = options.hash.hidden;
  365 |             const disabled = options.hash.disabled;
  366 |             const title = options.hash.title;
  367 |             const link = options.hash.link;
  368 |             const action = options.hash.action || name;
  369 |             const iconHtml = options.hash.iconHtml;
  370 |             const iconClass = options.hash.iconClass;
  371 | 
  372 |             let html =
  373 |                 options.hash.html ||
  374 |                 options.hash.text ||
  375 |                 (
  376 |                     labelTranslation ?
  377 |                         this.language.translatePath(labelTranslation) :
  378 |                         this.language.translate(label, 'labels', scope)
  379 |                 );
  380 | 
  381 |             if (!options.hash.html) {
  382 |                 html = this.escapeString(html);
  383 |             }
  384 | 
  385 |             if (iconHtml) {
  386 |                 html = iconHtml + ' ' + html;
  387 |             }
  388 |             else if (iconClass) {
  389 |                 const iconHtml = $('<span>').addClass(iconClass).get(0).outerHTML;
  390 | 
  391 |                 html = iconHtml + ' ' + html;
  392 |             }
  393 | 
  394 |             const $li = $('<li>')
  395 |                 .addClass(hidden ? 'hidden' : '')
  396 |                 .addClass(disabled ? 'disabled' : '');
  397 | 
  398 |             const $a = $('<a>')
  399 |                 .attr('role', 'button')
  400 |                 .attr('tabindex', '0')
  401 |                 .attr('data-name', name)
  402 |                 .addClass(options.hash.className || '')
  403 |                 .addClass('action')
  404 |                 .html(html);
  405 | 
  406 |             if (action) {
  407 |                 $a.attr('data-action', action);
  408 |             }
  409 | 
  410 |             $li.append($a);
  411 | 
  412 |             link ?
  413 |                 $a.attr('href', link) :
  414 |                 $a.attr('role', 'button');
  415 | 
  416 |             if (data) {
  417 |                 for (const key in data) {
  418 |                     $a.attr('data-' + Espo.Utils.camelCaseToHyphen(key), data[key]);
  419 |                 }
  420 |             }
  421 | 
  422 |             if (disabled) {
  423 |                 $li.attr('disabled', 'disabled');
  424 |             }
  425 | 
  426 |             if (title) {
  427 |                 $a.attr('title', title);
  428 |             }
  429 | 
  430 |             return new Handlebars.SafeString($li.get(0).outerHTML);
  431 |         });
  432 | 
  433 |         Handlebars.registerHelper('button', (name, options) => {
  434 |             const style = options.hash.style || 'default';
  435 |             const scope = options.hash.scope || null;
  436 |             const label = options.hash.label || name;
  437 |             const labelTranslation = options.hash.labelTranslation;
  438 |             const link = options.hash.link;
  439 |             const iconHtml = options.hash.iconHtml;
  440 |             const iconClass = options.hash.iconClass;
  441 | 
  442 |             let html =
  443 |                 options.hash.html ||
  444 |                 options.hash.text ||
  445 |                 (
  446 |                     labelTranslation ?
  447 |                         this.language.translatePath(labelTranslation) :
  448 |                         this.language.translate(label, 'labels', scope)
  449 |                 );
  450 | 
  451 |             if (!options.hash.html) {
  452 |                 html = this.escapeString(html);
  453 |             }
  454 | 
  455 |             if (iconHtml) {
  456 |                 html = iconHtml + ' ' + '<span>' + html + '</span>';
  457 |             }
  458 |             else if (iconClass) {
  459 |                 const iconHtml = $('<span>').addClass(iconClass).get(0).outerHTML;
  460 | 
  461 |                 html = iconHtml + ' ' + '<span>' + html + '</span>';
  462 |             }
  463 | 
  464 |             const tag = link ? '<a>' : '<button>';
  465 | 
  466 |             const $button = $(tag)
  467 |                 .addClass('btn action')
  468 |                 .addClass(options.hash.className || '')
  469 |                 .addClass(options.hash.hidden ? 'hidden' : '')
  470 |                 .addClass(options.hash.disabled ? 'disabled' : '')
  471 |                 .attr('data-action', name)
  472 |                 .attr('data-name', name)
  473 |                 .addClass('btn-' + style)
  474 |                 .html(html);
  475 | 
  476 |             link ?
  477 |                 $button.href(link) :
  478 |                 $button.attr('type', 'button')
  479 | 
  480 |             if (options.hash.disabled) {
  481 |                 $button.attr('disabled', 'disabled');
  482 |             }
  483 | 
  484 |             if (options.hash.title) {
  485 |                 $button.attr('title', options.hash.title);
  486 |             }
  487 | 
  488 |             return new Handlebars.SafeString($button.get(0).outerHTML);
  489 |         });
  490 | 
  491 |         Handlebars.registerHelper('hyphen', (string) => {
  492 |             return Espo.Utils.convert(string, 'c-h');
  493 |         });
  494 | 
  495 |         Handlebars.registerHelper('toDom', (string) => {
  496 |             return Espo.Utils.toDom(string);
  497 |         });
  498 | 
  499 |         // noinspection SpellCheckingInspection
  500 |         Handlebars.registerHelper('breaklines', (text) => {
  501 |             text = Handlebars.Utils.escapeExpression(text || '');
  502 |             text = text.replace(/(\r\n|\n|\r)/gm, '<br>');
  503 | 
  504 |             return new Handlebars.SafeString(text);
  505 |         });
  506 | 
  507 |         Handlebars.registerHelper('complexText', (text, options) => {
  508 |             if (typeof text !== 'string' && !(text instanceof String)) {
  509 |                 return '';
  510 |             }
  511 | 
  512 |             return this.transformMarkdownText(text, options.hash);
  513 |         });
  514 | 
  515 |         Handlebars.registerHelper('translateOption', (name, options) => {
  516 |             const scope = options.hash.scope || null;
  517 |             const field = options.hash.field || null;
  518 | 
  519 |             if (!field) {
  520 |                 return '';
  521 |             }
  522 | 
  523 |             let translationHash = options.hash.translatedOptions || null;
  524 | 
  525 |             if (translationHash === null) {
  526 |                 translationHash = this.language.translate(/** @type {string} */field, 'options', scope) || {};
  527 | 
  528 |                 if (typeof translationHash !== 'object') {
  529 |                     translationHash = {};
  530 |                 }
  531 |             }
  532 | 
  533 |             if (name === null) {
  534 |                 name = '';
  535 |             }
  536 | 
  537 |             return translationHash[name] || name;
  538 |         });
  539 | 
  540 |         Handlebars.registerHelper('options', (/** any[] */list, value, options) => {
  541 |             if (typeof value === 'undefined') {
  542 |                 value = false;
  543 |             }
  544 | 
  545 |             list = list || [];
  546 | 
  547 |             let html = '';
  548 | 
  549 |             const multiple = (Object.prototype.toString.call(value) === '[object Array]');
  550 | 
  551 |             const checkOption = name => {
  552 |                 if (multiple) {
  553 |                     return value.indexOf(name) !== -1;
  554 |                 }
  555 | 
  556 |                 return value === name || (!value && !name && name !== 0);
  557 |             };
  558 | 
  559 |             options.hash = /** @type {Record} */options.hash || {};
  560 | 
  561 |             const scope = options.hash.scope || false;
  562 |             const category = options.hash.category || false;
  563 |             const field = options.hash.field || false;
  564 |             const styleMap = options.hash.styleMap || {};
  565 | 
  566 |             if (!multiple && options.hash.includeMissingOption && (value || value === '')) {
  567 |                 if (!list.includes(value)) {
  568 |                     list = Espo.Utils.clone(list);
  569 | 
  570 |                     list.push(value);
  571 |                 }
  572 |             }
  573 | 
  574 |             let translationHash = options.hash.translationHash ||
  575 |                 options.hash.translatedOptions ||
  576 |                 null;
  577 | 
  578 |             if (translationHash === null) {
  579 |                 translationHash = {};
  580 | 
  581 |                 if (!category && field) {
  582 |                     translationHash = this.language
  583 |                         .translate(/** @type {string} */field, 'options', /** @type {string} */scope) || {};
  584 | 
  585 |                     if (typeof translationHash !== 'object') {
  586 |                         translationHash = {};
  587 |                     }
  588 |                 }
  589 |             }
  590 | 
  591 |             const translate = name => {
  592 |                 if (!category) {
  593 |                     return translationHash[name] || name;
  594 |                 }
  595 | 
  596 |                 return this.language.translate(name, category, /** @type {string} */scope);
  597 |             };
  598 | 
  599 |             for (const key in list) {
  600 |                 const value = list[key];
  601 |                 const label = translate(value);
  602 | 
  603 |                 const $option =
  604 |                     $('<option>')
  605 |                         .attr('value', value)
  606 |                         .addClass(styleMap[value] ? 'text-' + styleMap[value] : '')
  607 |                         .text(label);
  608 | 
  609 |                 if (checkOption(list[key])) {
  610 |                     $option.attr('selected', 'selected')
  611 |                 }
  612 | 
  613 |                 html += $option.get(0).outerHTML;
  614 |             }
  615 | 
  616 |             return new Handlebars.SafeString(html);
  617 |         });
  618 | 
  619 |         Handlebars.registerHelper('basePath', () => {
  620 |             return this.basePath || '';
  621 |         });
  622 |     }
  623 | 
  624 |     /**
  625 |      * Get an application parameter.
  626 |      *
  627 |      * @param {string} name
  628 |      * @returns {*}
  629 |      */
  630 |     getAppParam(name) {
  631 |         if (!this.appParams) {
  632 |             return undefined;
  633 |         }
  634 | 
  635 |         return this.appParams.get(name);
  636 |     }
  637 | 
  638 |     /**
  639 |      * Escape a string.
  640 |      *
  641 |      * @param {string} text A string.
  642 |      * @returns {string}
  643 |      */
  644 |     escapeString(text) {
  645 |         return Handlebars.Utils.escapeExpression(text);
  646 |     }
  647 | 
  648 |     /**
  649 |      * Get a user avatar HTML.
  650 |      *
  651 |      * @param {string} id A user ID.
  652 |      * @param {'small'|'medium'|'large'} [size='small'] A size.
  653 |      * @param {int} [width=16]
  654 |      * @param {string} [additionalClassName]  An additional class-name.
  655 |      * @returns {string}
  656 |      */
  657 |     getAvatarHtml(id, size, width, additionalClassName) {
  658 |         if (this.config.get('avatarsDisabled')) {
  659 |             return '';
  660 |         }
  661 | 
  662 |         const t = this.cache ? this.cache.get('app', 'timestamp') : this.settings.get('cacheTimestamp');
  663 | 
  664 |         const basePath = this.basePath || '';
  665 |         size = size || 'small';
  666 |         width = width || 16;
  667 | 
  668 |         let className = 'avatar';
  669 | 
  670 |         if (additionalClassName) {
  671 |             className += ' ' + additionalClassName;
  672 |         }
  673 | 
  674 |         // noinspection RequiredAttributes,HtmlRequiredAltAttribute
  675 |         return $(`<img>`)
  676 |             .attr('src', `${basePath}?entryPoint=avatar&size=${size}&id=${id}&t=${t}`)
  677 |             .attr('alt', 'avatar')
  678 |             .addClass(className)
  679 |             .attr('data-width', width.toString())
  680 |             .css('width', `var(--${width.toString()}px)`)
  681 |             .attr('draggable', 'false')
  682 |             .get(0).outerHTML;
  683 |     }
  684 | 
  685 |     /**
  686 |      * A Markdown text to HTML (one-line).
  687 |      *
  688 |      * @param {string} text A text.
  689 |      * @returns {Handlebars.SafeString} HTML.
  690 |      */
  691 |     transformMarkdownInlineText(text) {
  692 |         return this.transformMarkdownText(text, {inline: true});
  693 |     }
  694 | 
  695 |     /**
  696 |      * A Markdown text to HTML.
  697 |      *
  698 |      * @param {string} text A text.
  699 |      * @param {{inline?: boolean, linksInNewTab?: boolean}} [options] Options.
  700 |      * @returns {Handlebars.SafeString} HTML.
  701 |      */
  702 |     transformMarkdownText(text, options) {
  703 |         text = text || '';
  704 | 
  705 |         // noinspection RegExpRedundantEscape
  706 |         text = text.replace(/\</g, '\\<');
  707 | 
  708 |         this.mdBeforeList.forEach(item => {
  709 |             text = text.replace(item.regex, item.value);
  710 |         });
  711 | 
  712 |         options = options || {};
  713 | 
  714 |         text = options.inline ?
  715 |             marked.parseInline(text) :
  716 |             marked.parse(text);
  717 | 
  718 |         text = DOMPurify.sanitize(text, {}).toString();
  719 | 
  720 |         if (options.linksInNewTab) {
  721 |             text = text.replace(/<a href=/gm, '<a target="_blank" rel="noopener noreferrer" href=');
  722 |         }
  723 | 
  724 |         text = text.replace(
  725 |             /<a href="mailto:([^"]*)"/gm,
  726 |             '<a role="button" class="selectable" data-email-address="$1" data-action="mailTo"'
  727 |         );
  728 | 
  729 |         return new Handlebars.SafeString(text);
  730 |     }
  731 | 
  732 |     /**
  733 |      * Get a color-icon HTML for a scope.
  734 |      *
  735 |      * @param {string} scope A scope.
  736 |      * @param {boolean} [noWhiteSpace=false] No white space.
  737 |      * @param {string} [additionalClassName] An additional class-name.
  738 |      * @returns {string}
  739 |      */
  740 |     getScopeColorIconHtml(scope, noWhiteSpace, additionalClassName) {
  741 |         if (this.config.get('scopeColorsDisabled') || this.preferences.get('scopeColorsDisabled')) {
  742 |             return '';
  743 |         }
  744 | 
  745 |         const color = this.metadata.get(['clientDefs', scope, 'color']);
  746 | 
  747 |         let html = '';
  748 | 
  749 |         if (color) {
  750 |             const $span = $('<span class="color-icon fas fa-square">');
  751 | 
  752 |             $span.css('color', color);
  753 | 
  754 |             if (additionalClassName) {
  755 |                 $span.addClass(additionalClassName);
  756 |             }
  757 | 
  758 |             html = $span.get(0).outerHTML;
  759 |         }
  760 | 
  761 |         if (!noWhiteSpace) {
  762 |             if (html) {
  763 |                 html += `<span style="user-select: none;">&nbsp;</span>`;
  764 |             }
  765 |         }
  766 | 
  767 |         return html;
  768 |     }
  769 | 
  770 |     /**
  771 |      * Sanitize HTML.
  772 |      *
  773 |      * @param {string} text HTML.
  774 |      * @param {Object} [options] Options.
  775 |      * @returns {string}
  776 |      */
  777 |     sanitizeHtml(text, options) {
  778 |         return DOMPurify.sanitize(text, options);
  779 |     }
  780 | 
  781 |     /**
  782 |      * Moderately sanitize HTML.
  783 |      *
  784 |      * @param {string} value HTML.
  785 |      * @returns {string}
  786 |      */
  787 |     moderateSanitizeHtml(value) {
  788 |         value = value || '';
  789 |         value = value.replace(/<\/?(base)[^><]*>/gi, '');
  790 |         value = value.replace(/<\/?(object)[^><]*>/gi, '');
  791 |         value = value.replace(/<\/?(embed)[^><]*>/gi, '');
  792 |         value = value.replace(/<\/?(applet)[^><]*>/gi, '');
  793 |         value = value.replace(/<\/?(iframe)[^><]*>/gi, '');
  794 |         value = value.replace(/<\/?(script)[^><]*>/gi, '');
  795 |         value = value.replace(/<[^><]*([^a-z]on[a-z]+)=[^><]*>/gi, function (match) {
  796 |             return match.replace(/[^a-z]on[a-z]+=/gi, ' data-handler-stripped=');
  797 |         });
  798 | 
  799 |         value = this.stripEventHandlersInHtml(value);
  800 | 
  801 |         value = value.replace(/href=" *javascript:(.*?)"/gi, () => {
  802 |             return 'removed=""';
  803 |         });
  804 | 
  805 |         value = value.replace(/href=' *javascript:(.*?)'/gi, () => {
  806 |             return 'removed=""';
  807 |         });
  808 | 
  809 |         value = value.replace(/src=" *javascript:(.*?)"/gi, () => {
  810 |             return 'removed=""';
  811 |         });
  812 | 
  813 |         value = value.replace(/src=' *javascript:(.*?)'/gi, () => {
  814 |             return 'removed=""';
  815 |         });
  816 | 
  817 |         return value;
  818 |     }
  819 | 
  820 |     /**
  821 |      * Strip event handlers in HTML.
  822 |      *
  823 |      * @param {string} html HTML.
  824 |      * @returns {string}
  825 |      */
  826 |     stripEventHandlersInHtml(html) {
  827 |         let j; // @todo Revise.
  828 | 
  829 |         function stripHTML() {
  830 |             html = html.slice(0, strip) + html.slice(j);
  831 |             j = strip;
  832 | 
  833 |             strip = false;
  834 |         }
  835 | 
  836 |         function isValidTagChar(str) {
  837 |             return str.match(/[a-z?\\\/!]/i);
  838 |         }
  839 | 
  840 |         let strip = false;
  841 |         let lastQuote = false;
  842 | 
  843 |         for (let i = 0; i < html.length; i++){
  844 |             if (html[i] === '<' && html[i + 1] && isValidTagChar(html[i + 1])) {
  845 |                 i++;
  846 | 
  847 |                 for (let j = i; j < html.length; j++){
  848 |                     if (!lastQuote && html[j] === '>'){
  849 |                         if (strip) {
  850 |                             stripHTML();
  851 |                         }
  852 | 
  853 |                         i = j;
  854 | 
  855 |                         break;
  856 |                     }
  857 | 
  858 |                     // noinspection JSIncompatibleTypesComparison
  859 |                     if (lastQuote === html[j]){
  860 |                         lastQuote = false;
  861 | 
  862 |                         continue;
  863 |                     }
  864 | 
  865 |                     if (!lastQuote && html[j - 1] === "=" && (html[j] === "'" || html[j] === '"')) {
  866 |                         lastQuote = html[j];
  867 |                     }
  868 | 
  869 |                     if (!lastQuote && html[j - 2] === " " && html[j - 1] === "o" && html[j] === "n") {
  870 |                         strip = j - 2;
  871 |                     }
  872 | 
  873 |                     if (strip && html[j] === " " && !lastQuote){
  874 |                         stripHTML();
  875 |                     }
  876 |                 }
  877 |             }
  878 |         }
  879 | 
  880 |         return html;
  881 |     }
  882 | 
  883 |     /**
  884 |      * Calculate a content container height.
  885 |      *
  886 |      * @param {HTMLElement|JQuery} element An element.
  887 |      * @returns {number}
  888 |      */
  889 |     calculateContentContainerHeight(element) {
  890 |         const smallScreenWidth = this.themeManager.getParam('screenWidthXs');
  891 | 
  892 |         const $window = $(window);
  893 | 
  894 |         const footerHeight = $('#footer').height() || 26;
  895 |         let top = 0;
  896 | 
  897 |         element = $(element).get(0);
  898 | 
  899 |         if (element) {
  900 |             top = element.getBoundingClientRect().top;
  901 | 
  902 |             if ($window.width() < smallScreenWidth) {
  903 |                 const $navbarCollapse = $('#navbar .navbar-body');
  904 | 
  905 |                 if ($navbarCollapse.hasClass('in') || $navbarCollapse.hasClass('collapsing')) {
  906 |                     top -= $navbarCollapse.height();
  907 |                 }
  908 |             }
  909 |         }
  910 | 
  911 |         const spaceHeight = top + footerHeight;
  912 | 
  913 |         return $window.height() - spaceHeight - 20;
  914 |     }
  915 | 
  916 |     /**
  917 |      * Process view-setup-handlers.
  918 |      *
  919 |      * @param {module:view} view A view.
  920 |      * @param {string} type A view-setup-handler type.
  921 |      * @param {string} [scope] A scope.
  922 |      * @return Promise
  923 |      */
  924 |     processSetupHandlers(view, type, scope) {
  925 |         // noinspection JSUnresolvedReference
  926 |         scope = scope || view.scope || view.entityType;
  927 | 
  928 |         let handlerIdList = this.metadata.get(['clientDefs', 'Global', 'viewSetupHandlers', type]) || [];
  929 | 
  930 |         if (scope) {
  931 |             handlerIdList = handlerIdList
  932 |                 .concat(
  933 |                     this.metadata.get(['clientDefs', scope, 'viewSetupHandlers', type]) || []
  934 |                 );
  935 |         }
  936 | 
  937 |         if (handlerIdList.length === 0) {
  938 |             return Promise.resolve();
  939 |         }
  940 | 
  941 |         /**
  942 |          * @interface
  943 |          * @name ViewHelper~Handler
  944 |          */
  945 | 
  946 |         /**
  947 |          * @function
  948 |          * @name ViewHelper~Handler#process
  949 |          * @param {module:view} [view] Deprecated.
  950 |          */
  951 |         const promiseList = [];
  952 | 
  953 |         for (const id of handlerIdList) {
  954 |             const promise = new Promise(resolve => {
  955 |                 Espo.loader.require(id, /** typeof ViewHelper~Handler */Handler => {
  956 |                     const result = (new Handler(view)).process(view);
  957 | 
  958 |                     if (result && Object.prototype.toString.call(result) === '[object Promise]') {
  959 |                         result.then(() => resolve());
  960 | 
  961 |                         return;
  962 |                     }
  963 | 
  964 |                     resolve();
  965 |                 });
  966 |             });
  967 | 
  968 |             promiseList.push(promise);
  969 |         }
  970 | 
  971 |         return Promise.all(promiseList);
  972 |     }
  973 | 
  974 |     /** @private */
  975 |     _isXsScreen
  976 | 
  977 |     /**
  978 |      * Is xs screen width.
  979 |      *
  980 |      * @return {boolean}
  981 |      */
  982 |     isXsScreen() {
  983 |         if (this._isXsScreen == null) {
  984 |             this._isXsScreen = window.innerWidth < this.themeManager.getParam('screenWidthXs');
  985 |         }
  986 | 
  987 |         return this._isXsScreen;
  988 |     }
  989 | }
  990 | 
  991 | export default ViewHelper;
===== END FILE: client/src/view-helper.js =====

===== FILE: client/src/views/stream/fields/post.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | import TextFieldView from 'views/fields/text';
   30 | 
   31 | export default class StreamPostFieldView extends TextFieldView {
   32 | 
   33 |     data() {
   34 |         const data = super.data();
   35 | 
   36 |         if (this.isDetailMode() || this.isListMode()) {
   37 |             data.htmlValue = this.getTransformedValue();
   38 |         }
   39 | 
   40 |         return data;
   41 |     }
   42 | 
   43 |     /**
   44 |      * @private
   45 |      * @return {Handlebars.SafeString|string}
   46 |      */
   47 |     getTransformedValue() {
   48 |         let text = super.getValueForDisplay();
   49 | 
   50 |         if (typeof text !== 'string' && !(text instanceof String)) {
   51 |             return '';
   52 |         }
   53 | 
   54 |         /** @type {Record} */
   55 |         const data = this.model.attributes.data || {}
   56 | 
   57 |         const mentionData = /** @type {Record.<string, {id: string, name: string}>} */
   58 |             data.mentions || {};
   59 | 
   60 |         const items = Object.keys(mentionData).sort((a, b) => b.length - a.length);
   61 | 
   62 |         if (!items.length) {
   63 |             return this.getHelper().transformMarkdownText(text);
   64 |         }
   65 | 
   66 |         items.forEach(item => {
   67 |             const name = mentionData[item].name;
   68 |             const id = mentionData[item].id;
   69 | 
   70 |             const part = `[${name}](#User/view/${id})`;
   71 | 
   72 |             text = text.replace(new RegExp(item, 'g'), part);
   73 |         });
   74 | 
   75 |         let html = this.getHelper().transformMarkdownText(text).toString();
   76 | 
   77 |         const body = new DOMParser().parseFromString(html, 'text/html').body;
   78 | 
   79 |         items.forEach(item => {
   80 |             const id = mentionData[item].id;
   81 |             const url = `#User/view/${id}`;
   82 | 
   83 |             const avatarHtml = this.getHelper().getAvatarHtml(id, 'small', 16, 'avatar-link');
   84 | 
   85 |             if (!avatarHtml) {
   86 |                 return;
   87 |             }
   88 | 
   89 |             const img = new DOMParser().parseFromString(avatarHtml, 'text/html').body.childNodes[0];
   90 | 
   91 |             body.querySelectorAll(`a[href="${url}"]`).forEach(a => {
   92 |                 if (id === this.getUser().id) {
   93 |                     a.classList.add('text-warning');
   94 |                 }
   95 | 
   96 |                 const span = document.createElement('span');
   97 |                 span.classList.add('nowrap', 'name-avatar');
   98 | 
   99 |                 span.append(img.cloneNode());
  100 | 
  101 |                 a.parentNode.replaceChild(span, a);
  102 | 
  103 |                 span.append(a);
  104 |             });
  105 |         });
  106 | 
  107 |         html = body.innerHTML;
  108 | 
  109 |         return html;
  110 |     }
  111 | }
===== END FILE: client/src/views/stream/fields/post.js =====

===== FILE: client/src/views/fields/wysiwyg.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | /** @module views/fields/wysiwyg */
   30 | 
   31 | import TextFieldView from 'views/fields/text';
   32 | import {init as initSummernoteCustom} from 'helpers/misc/summernote-custom';
   33 | 
   34 | /**
   35 |  * A wysiwyg field.
   36 |  *
   37 |  * @extends TextFieldView<module:views/fields/wysiwyg~params>
   38 |  */
   39 | class WysiwygFieldView extends TextFieldView {
   40 | 
   41 |     /**
   42 |      * @typedef {Object} module:views/fields/wysiwyg~options
   43 |      * @property {
   44 |      *     module:views/fields/wysiwyg~params &
   45 |      *     module:views/fields/base~params &
   46 |      *     Record
   47 |      * } [params] Parameters.
   48 |      */
   49 | 
   50 |     /**
   51 |      * @typedef {Object} module:views/fields/wysiwyg~params
   52 |      * @property {boolean} [required] Required.
   53 |      * @property {number} [maxLength] A max length.
   54 |      * @property {number} [height] A height in pixels.
   55 |      * @property {number} [minHeight] A min height in pixels.
   56 |      * @property {boolean} [useIframe] Use iframe.
   57 |      * @property {Array} [toolbar] A custom toolbar.
   58 |      * @property {string} [attachmentField] An attachment field name.
   59 |      */
   60 | 
   61 |     /**
   62 |      * @param {
   63 |      *     module:views/fields/wysiwyg~options &
   64 |      *     module:views/fields/base~options
   65 |      * } options Options.
   66 |      */
   67 |     constructor(options) {
   68 |         super(options);
   69 |     }
   70 | 
   71 |     type = 'wysiwyg'
   72 | 
   73 |     listTemplate = 'fields/wysiwyg/detail'
   74 |     detailTemplate = 'fields/wysiwyg/detail'
   75 |     editTemplate = 'fields/wysiwyg/edit'
   76 | 
   77 |     height = 250
   78 |     rowsDefault = 10000
   79 |     fallbackBodySideMargin = 5
   80 |     fallbackBodyTopMargin = 4
   81 |     seeMoreDisabled = true
   82 |     fetchEmptyValueAsNull = true
   83 |     validationElementSelector = '.note-editor'
   84 |     htmlPurificationDisabled = false
   85 |     htmlPurificationForEditDisabled = false
   86 |     tableClassName = 'table table-bordered'
   87 |     noStylesheet = false
   88 |     useIframe = false
   89 |     handlebars = false
   90 | 
   91 |     /** @protected */
   92 |     toolbar
   93 |     /** @protected */
   94 |     hasBodyPlainField = false
   95 | 
   96 |     events = {
   97 |         /** @this WysiwygFieldView */
   98 |         'click .note-editable': function () {
   99 |             this.fixPopovers();
  100 |         },
  101 |         /** @this WysiwygFieldView */
  102 |         'focus .note-editable': function () {
  103 |             this.$noteEditor.addClass('in-focus');
  104 |         },
  105 |         /** @this WysiwygFieldView */
  106 |         'blur .note-editable': function () {
  107 |             this.$noteEditor.removeClass('in-focus');
  108 |         },
  109 |     }
  110 | 
  111 |     setup() {
  112 |         super.setup();
  113 |         this.loadSummernote();
  114 | 
  115 |         if ('height' in this.params) {
  116 |             this.height = this.params.height;
  117 |         }
  118 | 
  119 |         if ('minHeight' in this.params) {
  120 |             this.minHeight = this.params.minHeight;
  121 |         }
  122 | 
  123 |         this.useIframe = this.params.useIframe || this.useIframe;
  124 | 
  125 |         this.setupToolbar();
  126 |         this.setupIsHtml();
  127 | 
  128 |         this.once('remove', () => this.destroySummernote());
  129 |         this.on('inline-edit-off', () => this.destroySummernote());
  130 |         this.on('render', () => this.destroySummernote());
  131 | 
  132 |         this.once('remove', () => {
  133 |             $(window).off(`resize.${this.cid}`);
  134 | 
  135 |             if (this.$scrollable) {
  136 |                 this.$scrollable.off(`scroll.${this.cid}-edit`);
  137 |             }
  138 |         });
  139 |     }
  140 | 
  141 |     /** @private */
  142 |     loadSummernote() {
  143 |         this.wait(
  144 |             Espo.loader.requirePromise('lib!summernote')
  145 |                 .then(() => {
  146 |                     if (!$.summernote.options || 'espoImage' in $.summernote.options) {
  147 |                         return;
  148 |                     }
  149 | 
  150 |                     this.initEspoPlugin();
  151 |                 })
  152 |         );
  153 |     }
  154 | 
  155 |     /** @protected */
  156 |     setupIsHtml() {
  157 |         if (!this.hasBodyPlainField) {
  158 |             return;
  159 |         }
  160 | 
  161 |         this.listenTo(this.model, 'change:isHtml', (model, value, o) => {
  162 |             if (o.ui && this.isEditMode()) {
  163 |                 if (!this.isRendered()) {
  164 |                     return;
  165 |                 }
  166 | 
  167 |                 if (this.isHtml()) {
  168 |                     let value = this.plainToHtml(this.model.get(this.name));
  169 | 
  170 |                     if (
  171 |                         this.lastHtmlValue &&
  172 |                         this.model.get(this.name) === this.htmlToPlain(this.lastHtmlValue)
  173 |                     ) {
  174 |                         value = this.lastHtmlValue;
  175 |                     }
  176 | 
  177 |                     this.model.set(this.name, value, {skipReRender: true});
  178 |                     this.enableWysiwygMode();
  179 | 
  180 |                     return;
  181 |                 }
  182 | 
  183 |                 this.lastHtmlValue = this.model.get(this.name);
  184 |                 const value = this.htmlToPlain(this.model.get(this.name));
  185 | 
  186 |                 this.disableWysiwygMode();
  187 |                 this.model.set(this.name, value);
  188 | 
  189 |                 return;
  190 |             }
  191 | 
  192 |             if (this.isDetailMode() && this.isRendered()) {
  193 |                 this.reRender();
  194 |             }
  195 |         });
  196 |     }
  197 | 
  198 |     data() {
  199 |         const data = super.data();
  200 | 
  201 |         data.useIframe = this.useIframe;
  202 |         data.isPlain = !this.isHtml();
  203 | 
  204 |         // noinspection JSValidateTypes
  205 |         return data;
  206 |     }
  207 | 
  208 |     setupToolbar() {
  209 |         this.buttons = {};
  210 | 
  211 |         const codeviewName = this.getConfig().get('wysiwygCodeEditorDisabled') ?
  212 |             'codeview' : 'aceCodeview';
  213 | 
  214 |         this.toolbar = this.params.toolbar || this.toolbar || [
  215 |             ['style', ['style']],
  216 |             ['style', ['bold', 'italic', 'underline', 'clear']],
  217 |             ['fontsize', ['fontsize']],
  218 |             ['color', ['color']],
  219 |             ['para', ['ul', 'ol', 'paragraph']],
  220 |             ['height', ['height']],
  221 |             ['table', ['espoTable', 'espoLink', 'espoImage', 'hr']],
  222 |             ['misc', [codeviewName, 'fullscreen']],
  223 |         ];
  224 | 
  225 |         if (this.params.toolbar) {
  226 |             return;
  227 |         }
  228 | 
  229 |         if (!this.params.attachmentField) {
  230 |             return;
  231 |         }
  232 | 
  233 |         this.toolbar.push(['attachment', ['attachment']]);
  234 | 
  235 |         this.buttons['attachment'] = () => {
  236 |             const ui = $.summernote.ui;
  237 | 
  238 |             const button = ui.button({
  239 |                 contents: '<i class="fas fa-paperclip"></i>',
  240 |                 tooltip: this.translate('Attach File'),
  241 |                 click: () => {
  242 |                     this.attachFile();
  243 |                 }
  244 |             });
  245 | 
  246 |             return button.render();
  247 |         };
  248 |     }
  249 | 
  250 |     /**
  251 |      * @protected
  252 |      * @return {boolean}
  253 |      */
  254 |     isHtml() {
  255 |         if (!this.hasBodyPlainField) {
  256 |             return true;
  257 |         }
  258 | 
  259 |         return !this.model.has('isHtml') || this.model.get('isHtml');
  260 |     }
  261 | 
  262 |     fixPopovers() {
  263 |         $('body > .note-popover').removeClass('hidden');
  264 |     }
  265 | 
  266 |     getValueForDisplay() {
  267 |         if (!this.isReadMode() && this.isHtml()) {
  268 |             return undefined;
  269 |         }
  270 | 
  271 |         const value = super.getValueForDisplay();
  272 | 
  273 |         if (!this.isHtml()) {
  274 |             return value;
  275 |         }
  276 | 
  277 |         return this.sanitizeHtml(value);
  278 |     }
  279 | 
  280 |     /**
  281 |      * @protected
  282 |      * @param {string} value
  283 |      * @return {string}
  284 |      */
  285 |     sanitizeHtml(value) {
  286 |         if (!value) {
  287 |             return '';
  288 |         }
  289 | 
  290 |         if (this.htmlPurificationDisabled) {
  291 |             return this.sanitizeHtmlLight(value);
  292 |         }
  293 | 
  294 |         value = this.getHelper().sanitizeHtml(value);
  295 | 
  296 |         if (this.isEditMode()) {
  297 |             // Trick to handle the issue that attributes are re-ordered.
  298 |             value = this.getHelper().sanitizeHtml(value);
  299 |         }
  300 | 
  301 |         return value;
  302 |     }
  303 | 
  304 |     sanitizeHtmlLight(value) {
  305 |        return this.getHelper().moderateSanitizeHtml(value);
  306 |     }
  307 | 
  308 |     getValueForEdit() {
  309 |         const value = this.model.get(this.name) || '';
  310 | 
  311 |         if (this.htmlPurificationForEditDisabled) {
  312 |             return this.sanitizeHtmlLight(value);
  313 |         }
  314 | 
  315 |         return this.sanitizeHtml(value);
  316 |     }
  317 | 
  318 |     afterRender() {
  319 |         super.afterRender();
  320 | 
  321 |         if (this.isEditMode()) {
  322 |             this.$summernote = this.$el.find('.summernote');
  323 |         }
  324 | 
  325 |         const language = this.getConfig().get('language');
  326 | 
  327 |         if (!(language in $.summernote.lang)) {
  328 |             $.summernote.lang[language] = this.getLanguage().translate('summernote', 'sets');
  329 |         }
  330 | 
  331 |         if (this.isEditMode()) {
  332 |             if (this.isHtml()) {
  333 |                 this.enableWysiwygMode();
  334 |             } else {
  335 |                 this.$element.removeClass('hidden');
  336 |             }
  337 | 
  338 |             if (this.params.attachmentField && this.isInlineEditMode()) {
  339 |                 this.$el.find('.note-attachment').addClass('hidden');
  340 |             }
  341 |         }
  342 | 
  343 |         if (this.isReadMode()) {
  344 |             this.renderDetail();
  345 |         }
  346 |     }
  347 | 
  348 |     renderDetail() {
  349 |         if (!this.isHtml()) {
  350 |             this.$el.find('.plain').removeClass('hidden');
  351 | 
  352 |             return;
  353 |         }
  354 | 
  355 |         if (!this.useIframe) {
  356 |             this.$element = this.$el.find('.html-container');
  357 | 
  358 |             return;
  359 |         }
  360 | 
  361 |         this.$el.find('iframe').removeClass('hidden');
  362 | 
  363 |         const $iframe = this.$el.find('iframe');
  364 | 
  365 |         /** @type {HTMLIFrameElement} */
  366 |         const iframeElement = this.iframe = $iframe.get(0);
  367 | 
  368 |         if (!iframeElement || !iframeElement.contentWindow) {
  369 |             return;
  370 |         }
  371 | 
  372 |         $iframe.on('load', () => {
  373 |             $iframe.contents().find('a').attr('target', '_blank');
  374 |         });
  375 | 
  376 |         const documentElement = iframeElement.contentWindow.document;
  377 | 
  378 |         let bodyHtml = this.getValueForIframe();
  379 | 
  380 |         const useFallbackStylesheet = this.getThemeManager().getParam('isDark') && this.htmlHasColors(bodyHtml);
  381 |         const addFallbackClass = this.getThemeManager().getParam('isDark') &&
  382 |             (this.htmlHasColors(bodyHtml) || this.noStylesheet);
  383 | 
  384 |         const $iframeContainer = $iframe.parent();
  385 | 
  386 |         addFallbackClass ?
  387 |             $iframeContainer.addClass('fallback') :
  388 |             $iframeContainer.removeClass('fallback');
  389 | 
  390 |         if (!this.noStylesheet) {
  391 |             const linkElement = iframeElement.contentWindow.document.createElement('link');
  392 | 
  393 |             linkElement.type = 'text/css';
  394 |             linkElement.rel = 'stylesheet';
  395 |             linkElement.href = this.getBasePath() + (
  396 |                 useFallbackStylesheet ?
  397 |                     this.getThemeManager().getIframeFallbackStylesheet() :
  398 |                     this.getThemeManager().getIframeStylesheet()
  399 |             );
  400 | 
  401 |             bodyHtml = linkElement.outerHTML + bodyHtml;
  402 |         }
  403 | 
  404 |         let headHtml = '';
  405 | 
  406 |         if (this.noStylesheet) {
  407 |             const styleElement = documentElement.createElement('style');
  408 | 
  409 |             styleElement.textContent = `\ntable.bordered, table.bordered td, table.bordered th {border: 1px solid;}\n`;
  410 | 
  411 |             headHtml = styleElement.outerHTML;
  412 |         }
  413 | 
  414 |         // noinspection HtmlRequiredTitleElement
  415 |         const documentHtml = `<head>${headHtml}</head><body>${bodyHtml}</body>`
  416 | 
  417 |         documentElement.write(documentHtml);
  418 |         documentElement.close();
  419 | 
  420 |         const $body = $iframe.contents().find('html body');
  421 | 
  422 |         $body.find('img').each((i, img) => {
  423 |             const $img = $(img);
  424 | 
  425 |             if ($img.css('max-width') !== 'none') {
  426 |                 return;
  427 |             }
  428 | 
  429 |             $img.css('max-width', '100%');
  430 |         });
  431 | 
  432 |         const $document = $(documentElement);
  433 | 
  434 |         // Make dropdowns closed.
  435 |         $document.on('click', () => {
  436 |             const event = new MouseEvent('click', {
  437 |                 bubbles: true,
  438 |             });
  439 | 
  440 |             $iframe[0].dispatchEvent(event);
  441 |         });
  442 | 
  443 |         // Make notifications & global-search popup closed.
  444 |         $document.on('mouseup', () => {
  445 |             const event = new MouseEvent('mouseup', {
  446 |                 bubbles: true,
  447 |             });
  448 | 
  449 |             $iframe[0].dispatchEvent(event);
  450 |         });
  451 | 
  452 |         // Make shortcuts working.
  453 |         $document.on('keydown', e => {
  454 |             const originalEvent = /** @type {KeyboardEvent} */ e.originalEvent;
  455 | 
  456 |             const event = new KeyboardEvent('keydown', {
  457 |                 bubbles: true,
  458 |                 code: originalEvent.code,
  459 |                 ctrlKey: originalEvent.ctrlKey,
  460 |                 metaKey: originalEvent.metaKey,
  461 |                 altKey: originalEvent.altKey,
  462 |             });
  463 | 
  464 |             $iframe[0].dispatchEvent(event);
  465 |         });
  466 | 
  467 |         const processWidth = function () {
  468 |             const bodyElement = $body.get(0);
  469 | 
  470 |             if (bodyElement) {
  471 |                 if (bodyElement.clientWidth !== iframeElement.scrollWidth) {
  472 |                     iframeElement.style.height = (iframeElement.scrollHeight + 20) + 'px';
  473 |                 }
  474 |             }
  475 |         };
  476 | 
  477 |         if (useFallbackStylesheet) {
  478 |             $iframeContainer.css({
  479 |                 paddingLeft: this.fallbackBodySideMargin + 'px',
  480 |                 paddingRight: this.fallbackBodySideMargin + 'px',
  481 |                 paddingTop: this.fallbackBodyTopMargin + 'px',
  482 |             });
  483 |         }
  484 | 
  485 |         const increaseHeightStep = 10;
  486 | 
  487 |         const processIncreaseHeight = function (iteration, previousDiff) {
  488 |             $body.css('height', '');
  489 | 
  490 |             iteration = iteration || 0;
  491 | 
  492 |             if (iteration > 200) {
  493 |                 return;
  494 |             }
  495 | 
  496 |             iteration ++;
  497 | 
  498 |             const diff = $document.height() - iframeElement.scrollHeight;
  499 | 
  500 |             if (typeof previousDiff !== 'undefined') {
  501 |                 if (diff === previousDiff) {
  502 |                     $body.css('height', (iframeElement.clientHeight - increaseHeightStep) + 'px');
  503 |                     processWidth();
  504 | 
  505 |                     return;
  506 |                 }
  507 |             }
  508 | 
  509 |             if (diff) {
  510 |                 const height = iframeElement.scrollHeight + increaseHeightStep;
  511 | 
  512 |                 iframeElement.style.height = height + 'px';
  513 |                 processIncreaseHeight(iteration, diff);
  514 |             } else {
  515 |                 processWidth();
  516 |             }
  517 |         };
  518 | 
  519 |         const processBg = () => {
  520 |             const color = iframeElement.contentWindow.getComputedStyle($body.get(0)).backgroundColor;
  521 | 
  522 |             $iframeContainer.css({
  523 |                 backgroundColor: color,
  524 |             });
  525 |         };
  526 | 
  527 |         const processHeight = function (isOnLoad) {
  528 |             if (!isOnLoad) {
  529 |                 $iframe.css({
  530 |                     overflowY: 'hidden',
  531 |                     overflowX: 'hidden',
  532 |                 });
  533 | 
  534 |                 iframeElement.style.height = '0px';
  535 |             }
  536 |             else {
  537 |                 if (iframeElement.scrollHeight >= $document.height()) {
  538 |                     return;
  539 |                 }
  540 |             }
  541 | 
  542 |             const $body = $iframe.contents().find('html body');
  543 |             let height = $body.height();
  544 | 
  545 |             if (height === 0) {
  546 |                 height = $body.children().height() + 100;
  547 |             }
  548 | 
  549 |             iframeElement.style.height = height + 'px';
  550 | 
  551 |             processIncreaseHeight();
  552 | 
  553 |             if (!isOnLoad) {
  554 |                 $iframe.css({
  555 |                     overflowY: 'hidden',
  556 |                     overflowX: 'scroll',
  557 |                 });
  558 |             }
  559 |         };
  560 | 
  561 |         $iframe.css({
  562 |             visibility: 'hidden'
  563 |         });
  564 | 
  565 |         setTimeout(() => {
  566 |             processHeight();
  567 | 
  568 |             $iframe.css({
  569 |                 visibility: 'visible',
  570 |             });
  571 | 
  572 |             $iframe.on('load', () => {
  573 |                 processHeight(true);
  574 | 
  575 |                 if (useFallbackStylesheet && !this.noStylesheet) {
  576 |                     processBg();
  577 |                 }
  578 |             });
  579 |         }, 40);
  580 | 
  581 |         if (!this.model.get(this.name)) {
  582 |             $iframe.addClass('hidden');
  583 |         }
  584 | 
  585 |         let windowWidth = $(window).width();
  586 | 
  587 |         $(window).off('resize.' + this.cid);
  588 |         $(window).on('resize.' + this.cid, () => {
  589 |             if ($(window).width() !== windowWidth) {
  590 |                 processHeight();
  591 |                 windowWidth = $(window).width();
  592 |             }
  593 |         });
  594 |     }
  595 | 
  596 |     /**
  597 |      * @protected
  598 |      * @return {string}
  599 |      */
  600 |     getValueForIframe() {
  601 |         return this.sanitizeHtml(this.model.get(this.name) || '');
  602 |     }
  603 | 
  604 |     enableWysiwygMode() {
  605 |         if (!this.$element) {
  606 |             return;
  607 |         }
  608 | 
  609 |         this.$element.addClass('hidden');
  610 |         this.$summernote.removeClass('hidden');
  611 | 
  612 |         const contents = this.getValueForEdit();
  613 | 
  614 |         this.$summernote.html(contents);
  615 | 
  616 |         // The same sanitizing in the email body field.
  617 |         this.$summernote.find('style').remove();
  618 |         this.$summernote.find('link[ref="stylesheet"]').remove();
  619 | 
  620 |         const keyMap = Espo.Utils.cloneDeep($.summernote.options.keyMap);
  621 | 
  622 |         keyMap.pc['CTRL+K'] = 'espoLink.show';
  623 |         keyMap.mac['CMD+K'] = 'espoLink.show';
  624 |         keyMap.pc['CTRL+DELETE'] = 'removeFormat';
  625 |         keyMap.mac['CMD+DELETE']  = 'removeFormat';
  626 | 
  627 |         delete keyMap.pc['CTRL+ENTER'];
  628 |         delete keyMap.mac['CMD+ENTER'];
  629 |         delete keyMap.pc['CTRL+BACKSLASH'];
  630 |         delete keyMap.mac['CMD+BACKSLASH'];
  631 | 
  632 |         const toolbar = this.toolbar;
  633 | 
  634 |         let lastChangeKeydown = new Date();
  635 |         const changeKeydownInterval = this.changeInterval * 1000;
  636 | 
  637 |         // noinspection JSUnusedGlobalSymbols
  638 |         const options = {
  639 |             handlebars: this.handlebars,
  640 |             prettifyHtml: false, // should not be true
  641 |             disableResizeEditor: true,
  642 |             isDark: this.getThemeManager().getParam('isDark'),
  643 |             espoView: this,
  644 |             lang: this.getConfig().get('language'),
  645 |             keyMap: keyMap,
  646 |             callbacks: {
  647 |                 onImageUpload: (files) => {
  648 |                     const file = files[0];
  649 | 
  650 |                     Espo.Ui.notify(this.translate('Uploading...'));
  651 | 
  652 |                     this.uploadInlineAttachment(file)
  653 |                         .then(attachment => {
  654 |                             const url = '?entryPoint=attachment&id=' + attachment.id;
  655 |                             this.$summernote.summernote('insertImage', url);
  656 | 
  657 |                             Espo.Ui.notify(false);
  658 |                         });
  659 |                 },
  660 |                 onBlur: () => {
  661 |                     this.trigger('change');
  662 |                 },
  663 |                 onKeydown: () => {
  664 |                     if (Date.now() - lastChangeKeydown > changeKeydownInterval) {
  665 |                         this.trigger('change');
  666 |                         lastChangeKeydown = Date.now();
  667 |                     }
  668 |                 },
  669 |             },
  670 |             onCreateLink(link) {
  671 |                 return link;
  672 |             },
  673 |             toolbar: toolbar,
  674 |             buttons: this.buttons,
  675 |             dialogsInBody: this.$el,
  676 |             codeviewFilter: true,
  677 |             tableClassName: this.tableClassName,
  678 |             // Dnd has issues.
  679 |             disableDragAndDrop: true,
  680 |             colorButton: {
  681 |                 foreColor: '#000000',
  682 |                 backColor: '#FFFFFF'
  683 |             },
  684 |         };
  685 | 
  686 |         if (this.height) {
  687 |             options.height = this.height;
  688 |         } else {
  689 |             let $scrollable = this.$el.closest('.modal-body');
  690 | 
  691 |             if (!$scrollable.length) {
  692 |                 $scrollable = $(window);
  693 |             }
  694 | 
  695 |             this.$scrollable = $scrollable;
  696 | 
  697 |             $scrollable.off(`scroll.${this.cid}-edit`);
  698 |             $scrollable.on(`scroll.${this.cid}-edit`, e => this.onScrollEdit(e));
  699 |         }
  700 | 
  701 |         if (this.minHeight) {
  702 |             options.minHeight = this.minHeight;
  703 |         }
  704 | 
  705 |         this.destroySummernote();
  706 | 
  707 |         this.$summernote.summernote(options);
  708 |         this.summernoteIsInitialized = true;
  709 | 
  710 |         this.$toolbar = this.$el.find('.note-toolbar');
  711 |         this.$area = this.$el.find('.note-editing-area');
  712 | 
  713 |         this.$noteEditor = this.$el.find('> .note-editor');
  714 |     }
  715 | 
  716 |     focusOnInlineEdit() {
  717 |         if (this.$noteEditor)  {
  718 |             this.$summernote.summernote('focus');
  719 | 
  720 |             return;
  721 |         }
  722 | 
  723 |         super.focusOnInlineEdit();
  724 |     }
  725 | 
  726 |     uploadInlineAttachment(file) {
  727 |         return new Promise((resolve, reject) => {
  728 |             this.getModelFactory().create('Attachment', attachment => {
  729 |                 const fileReader = new FileReader();
  730 | 
  731 |                 fileReader.onload = (e) => {
  732 |                     attachment.set('name', file.name);
  733 |                     attachment.set('type', file.type);
  734 |                     attachment.set('role', 'Inline Attachment');
  735 |                     attachment.set('global', true);
  736 |                     attachment.set('size', file.size);
  737 | 
  738 |                     if (this.model.id) {
  739 |                         attachment.set('relatedId', this.model.id);
  740 |                     }
  741 | 
  742 |                     attachment.set('relatedType', this.model.entityType);
  743 |                     attachment.set('file', e.target.result);
  744 |                     attachment.set('field', this.name);
  745 | 
  746 |                     attachment.save()
  747 |                         .then(() => resolve(attachment))
  748 |                         .catch(() => reject());
  749 |                 };
  750 | 
  751 |                 fileReader.readAsDataURL(file);
  752 |             });
  753 |         });
  754 |     }
  755 | 
  756 |     destroySummernote() {
  757 |         if (this.summernoteIsInitialized && this.$summernote) {
  758 |             this.$summernote.summernote('destroyAceCodeview');
  759 |             this.$summernote.summernote('destroy');
  760 |             this.summernoteIsInitialized = false;
  761 |         }
  762 |     }
  763 | 
  764 |     plainToHtml(html) {
  765 |         html = html || '';
  766 | 
  767 |         return html.replace(/\n/g, '<br>');
  768 |     }
  769 | 
  770 |     /**
  771 |      * @protected
  772 |      * @param {string} html
  773 |      * @return {string}
  774 |      */
  775 |     htmlToPlain(html) {
  776 |         const div = document.createElement('div');
  777 |         div.innerHTML = html;
  778 | 
  779 |         /**
  780 |          * @param {Node|HTMLElement} node
  781 |          * @return {string}
  782 |          */
  783 |         function processNode(node) {
  784 |             if (node.nodeType === Node.TEXT_NODE) {
  785 |                 return node.nodeValue;
  786 |             }
  787 | 
  788 |             if (node.nodeType === Node.ELEMENT_NODE) {
  789 |                 if (node instanceof HTMLAnchorElement) {
  790 |                     return `${node.textContent} (${node.href})`;
  791 |                 }
  792 | 
  793 |                 if (node instanceof HTMLQuoteElement) {
  794 |                     return `> ${node.textContent.trim()}`;
  795 |                 }
  796 | 
  797 |                 switch (node.tagName.toLowerCase()) {
  798 |                     case 'br':
  799 |                     case 'p':
  800 |                     case 'div':
  801 |                         return `\n${Array.from(node.childNodes).map(processNode).join('')}\n`;
  802 |                 }
  803 | 
  804 |                 return Array.from(node.childNodes).map(processNode).join('');
  805 |             }
  806 | 
  807 |             return '';
  808 |         }
  809 | 
  810 |         return processNode(div).replace(/\n{2,}/g, '\n\n').trim();
  811 |     }
  812 | 
  813 |     disableWysiwygMode() {
  814 |         this.destroySummernote();
  815 | 
  816 |         this.$noteEditor = null;
  817 | 
  818 |         if (this.$summernote) {
  819 |             this.$summernote.addClass('hidden');
  820 |         }
  821 | 
  822 |         this.$element.removeClass('hidden');
  823 | 
  824 |         if (this.$scrollable) {
  825 |             this.$scrollable.off('scroll.' + this.cid + '-edit');
  826 |         }
  827 |     }
  828 | 
  829 |     fetch() {
  830 |         const data = {};
  831 | 
  832 |         if (this.isHtml()) {
  833 |             let code = this.$summernote.summernote('code');
  834 | 
  835 |             if (code === '<p><br></p>') {
  836 |                 code = '';
  837 |             }
  838 | 
  839 |             const imageTagString =
  840 |                 `<img src="${window.location.origin}${window.location.pathname}?entryPoint=attachment`;
  841 | 
  842 |             code = code.replace(
  843 |                 new RegExp(imageTagString.replace(/([.*+?^=!:${}()|\[\]\/\\])/g, "\\$1"), 'g'),
  844 |                 '<img src="?entryPoint=attachment'
  845 |             );
  846 |             data[this.name] = code;
  847 |         } else {
  848 |             data[this.name] = this.$element.val();
  849 |         }
  850 | 
  851 |         if (this.fetchEmptyValueAsNull && !data[this.name]) {
  852 |             data[this.name] = null;
  853 |         }
  854 | 
  855 |         if (this.hasBodyPlainField && this.model.has('isHtml')) {
  856 |             const plainAttribute = this.name + 'Plain';
  857 | 
  858 |             if (data[this.name] === null) {
  859 |                 data[plainAttribute] = null;
  860 |             } else {
  861 |                 data[plainAttribute] = this.isHtml() ?
  862 |                     this.htmlToPlain(data[this.name]) :
  863 |                     data[this.name];
  864 |             }
  865 |         }
  866 | 
  867 |         return data;
  868 |     }
  869 | 
  870 |     onScrollEdit(e) {
  871 |         const $target = $(e.target);
  872 |         const toolbarHeight = this.$toolbar.height();
  873 |         const toolbarWidth = this.$toolbar.parent().width();
  874 |         let edgeTop, edgeTopAbsolute;
  875 | 
  876 |         // noinspection JSIncompatibleTypesComparison
  877 |         if ($target.get(0) === window.document) {
  878 |             const $buttonContainer = $target.find('.detail-button-container:not(.hidden)');
  879 |             const offset = $buttonContainer.offset();
  880 | 
  881 |             if (offset) {
  882 |                 edgeTop = offset.top + $buttonContainer.outerHeight();
  883 |                 edgeTopAbsolute = edgeTop - $(window).scrollTop();
  884 |             }
  885 |         }
  886 |         else {
  887 |             const offset = $target.offset();
  888 | 
  889 |             if (offset) {
  890 |                 edgeTop = offset.top;
  891 |                 edgeTopAbsolute = edgeTop - $(window).scrollTop();
  892 |             }
  893 |         }
  894 | 
  895 |         const top = this.$el.offset().top;
  896 |         const bottom = top + this.$el.height() - toolbarHeight;
  897 | 
  898 |         let toStick = false;
  899 | 
  900 |         if (edgeTop > top && bottom > edgeTop) {
  901 |             toStick = true;
  902 |         }
  903 | 
  904 |         if (toStick) {
  905 |             this.$toolbar.css({
  906 |                 top: edgeTopAbsolute + 'px',
  907 |                 width: toolbarWidth + 'px',
  908 |             });
  909 | 
  910 |             this.$toolbar.addClass('sticked');
  911 | 
  912 |             this.$area.css({
  913 |                 marginTop: toolbarHeight + 'px',
  914 |                 backgroundColor: ''
  915 |             });
  916 | 
  917 |             return;
  918 |         }
  919 | 
  920 |         this.$toolbar.css({
  921 |             top: '',
  922 |             width: '',
  923 |         });
  924 | 
  925 |         this.$toolbar.removeClass('sticked');
  926 | 
  927 |         this.$area.css({
  928 |             marginTop: '',
  929 |         });
  930 |     }
  931 | 
  932 |     attachFile() {
  933 |         const $form = this.$el.closest('.record');
  934 | 
  935 |         $form.find(`.field[data-name="${this.params.attachmentField}"] input.file`).click();
  936 | 
  937 |         this.stopListening(this.model, 'attachment-uploaded:attachments');
  938 | 
  939 |         this.listenToOnce(this.model, 'attachment-uploaded:attachments', /** module:model[] */attachments => {
  940 |             if (this.isEditMode()) {
  941 |                 const msg = this.translate('Attached') + '\n' +
  942 |                     attachments.map(m => m.attributes.name).join('\n');
  943 | 
  944 |                 Espo.Ui.notify(msg, 'success', 3000);
  945 |             }
  946 |         });
  947 |     }
  948 | 
  949 |     initEspoPlugin() {
  950 |         const langSets = this.getLanguage().get('Global', 'sets', 'summernote') || {
  951 |             image: {},
  952 |             link: {},
  953 |             video: {},
  954 |         };
  955 | 
  956 |         initSummernoteCustom(langSets);
  957 |     }
  958 | 
  959 |     htmlHasColors(string) {
  960 |         if (~string.indexOf('background-color:')) {
  961 |             return true;
  962 |         }
  963 | 
  964 |         if (~string.indexOf('color:')) {
  965 |             return true;
  966 |         }
  967 | 
  968 |         if (~string.indexOf('<font color="')) {
  969 |             return true;
  970 |         }
  971 | 
  972 |         return false;
  973 |     }
  974 | 
  975 |     /**
  976 |      * @param {string} text
  977 |      * @since 8.4.0
  978 |      */
  979 |     insertText(text) {
  980 |         if (this.isHtml()) {
  981 |             this.$summernote.summernote('insertText', text);
  982 |         }
  983 |     }
  984 | }
  985 | 
  986 | export default WysiwygFieldView;
===== END FILE: client/src/views/fields/wysiwyg.js =====

===== FILE: client/src/views/email/fields/body.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | import WysiwygFieldView from 'views/fields/wysiwyg';
   30 | 
   31 | class EmailBodyFieldView extends WysiwygFieldView {
   32 | 
   33 |     useIframe = true
   34 |     hasBodyPlainField = true
   35 |     toShowQuotePart = false;
   36 | 
   37 |     /**
   38 |      * @type {string}
   39 |      * @private
   40 |      */
   41 |     replyPart
   42 | 
   43 |     getAttributeList() {
   44 |         return ['body', 'bodyPlain'];
   45 |     }
   46 | 
   47 |     setupToolbar() {
   48 |         super.setupToolbar();
   49 | 
   50 |         const attachmentItem = this.toolbar.find(it => it[0] === 'attachment');
   51 | 
   52 |         if (attachmentItem) {
   53 |             attachmentItem[1].push('insert-field');
   54 |         } else {
   55 |             this.toolbar.push(['insert-field', ['insert-field']]);
   56 |         }
   57 | 
   58 | 
   59 |         this.buttons['insert-field'] = () => {
   60 |             const ui = $.summernote.ui;
   61 | 
   62 |             const button = ui.button({
   63 |                 contents: '<i class="fas fa-plus"></i>',
   64 |                 tooltip: this.translate('Insert Field', 'labels', 'Email'),
   65 |                 click: () => {
   66 |                     this.showInsertFieldModal();
   67 |                 },
   68 |             });
   69 | 
   70 |             return button.render();
   71 |         };
   72 | 
   73 |         this.listenTo(this.model, 'change', m => {
   74 |             if (!this.isRendered()) {
   75 |                 return;
   76 |             }
   77 | 
   78 |             if (m.hasChanged('parentId') || m.hasChanged('to')) {
   79 |                 this.controlInsertFieldButton();
   80 |             }
   81 |         });
   82 |     }
   83 | 
   84 |     onEditModeSet() {
   85 |         this.toShowQuotePart = false;
   86 | 
   87 |         return super.onEditModeSet();
   88 |     }
   89 | 
   90 |     afterRender() {
   91 |         super.afterRender();
   92 | 
   93 |         if (!this.element) {
   94 |             return;
   95 |         }
   96 | 
   97 |         this.controlInsertFieldButton();
   98 | 
   99 |         if (this.isReadMode() && this.replyPart) {
  100 |             this.element.appendChild(this.createShowQuotePartButton());
  101 |         }
  102 |     }
  103 | 
  104 |     controlInsertFieldButton() {
  105 |         const $b = this.$el.find('.note-insert-field > button');
  106 | 
  107 |         if (
  108 |             this.model.get('to') &&
  109 |             this.model.get('to').length ||
  110 |             this.model.get('parentId')
  111 |         ) {
  112 |             $b.removeAttr('disabled').removeClass('disabled');
  113 |         } else {
  114 |             $b.attr('disabled', 'disabled').addClass('disabled');
  115 |         }
  116 |     }
  117 | 
  118 |     showInsertFieldModal() {
  119 |         let to = this.model.get('to');
  120 | 
  121 |         if (to) {
  122 |             to = to.split(';')[0].trim();
  123 |         }
  124 | 
  125 |         const parentId = this.model.get('parentId');
  126 |         const parentType = this.model.get('parentType');
  127 | 
  128 |         Espo.Ui.notify(' ... ');
  129 | 
  130 |         this.createView('insertFieldDialog', 'views/email/modals/insert-field', {
  131 |             parentId: parentId,
  132 |             parentType: parentType,
  133 |             to: to,
  134 |         }, view => {
  135 |             view.render();
  136 | 
  137 |             Espo.Ui.notify();
  138 | 
  139 |             this.listenToOnce(view, 'insert', /** string */string => {
  140 |                 if (this.$summernote) {
  141 |                     if (string.includes('\n')) {
  142 |                         string = string.replace(/\r\n|\r|\n/g, '<br>');
  143 |                         const html = '<p>' + string + '</p>';
  144 | 
  145 |                         this.$summernote.summernote('editor.pasteHTML', html);
  146 |                     } else {
  147 |                         this.$summernote.summernote('editor.insertText', string);
  148 |                     }
  149 |                 }
  150 | 
  151 |                 this.clearView('insertFieldDialog');
  152 |             });
  153 |         });
  154 |     }
  155 | 
  156 |     getValueForIframe() {
  157 |         let contents = super.getValueForIframe();
  158 | 
  159 |         if (this.toShowQuotePart) {
  160 |             this.replyPart = undefined;
  161 | 
  162 |             return contents;
  163 |         }
  164 | 
  165 |         this.replyPart = undefined;
  166 | 
  167 |         contents = this.processQuotePart(contents);
  168 | 
  169 |         if (!this.replyPart) {
  170 |             return contents;
  171 |         }
  172 | 
  173 |         return contents
  174 |     }
  175 | 
  176 |     getValueForEdit() {
  177 |         this.replyPart = undefined;
  178 |         const contents = super.getValueForEdit();
  179 | 
  180 |         return this.processQuotePart(contents, true);
  181 |     }
  182 | 
  183 |     /**
  184 |      * @private
  185 |      * @param {string} contents
  186 |      * @param {boolean} [isEdit=false]
  187 |      * @return {string}
  188 |      */
  189 |     processQuotePart(contents, isEdit) {
  190 |         const container = document.createElement('div');
  191 |         container.innerHTML = contents;
  192 | 
  193 |         let selector = `:scope > [data-quote-start="true"]`;
  194 | 
  195 |         if (!isEdit) {
  196 |             selector +=
  197 |                 ', :scope > blockquote:last-child' +
  198 |                 ', :scope > div:last-child > blockquote:last-child';
  199 |         }
  200 | 
  201 |         let element = container.querySelector(selector);
  202 | 
  203 |         if (!element) {
  204 |             return contents;
  205 |         }
  206 | 
  207 |         container.querySelectorAll('style, link[ref="stylesheet"]').forEach(element => {
  208 |             element.parentElement.removeChild(element);
  209 |         });
  210 | 
  211 |         this.replyPart = '';
  212 |         /** @type {HTMLElement[]} */
  213 |         const removeList = [];
  214 | 
  215 |         while (element) {
  216 |             this.replyPart += element.outerHTML;
  217 | 
  218 |             removeList.push(element);
  219 |             element = element.nextElementSibling;
  220 |         }
  221 | 
  222 |         removeList.forEach(element => element.parentElement.removeChild(element));
  223 | 
  224 |         if (isEdit) {
  225 |             this.element.appendChild(this.createShowQuotePartButton());
  226 |         }
  227 | 
  228 |         return container.innerHTML;
  229 |     }
  230 | 
  231 |     /**
  232 |      * @private
  233 |      * @return {HTMLAnchorElement}
  234 |      */
  235 |     createShowQuotePartButton() {
  236 |         const a = this.showQuoteButtonElement = document.createElement('a');
  237 | 
  238 |         a.setAttribute('role', 'button');
  239 |         a.innerHTML = '...';
  240 |         a.classList.add('show-quote-button', 'btn', 'btn-default', 'btn-sm');
  241 |         a.addEventListener('click', () => this.showQuotePart());
  242 | 
  243 |         return a;
  244 |     }
  245 | 
  246 |     /** @private */
  247 |     showQuotePart() {
  248 |         if (this.isReadMode()) {
  249 |             this.toShowQuotePart = true;
  250 |             this.reRender();
  251 | 
  252 |             return;
  253 |         }
  254 | 
  255 |         const value = this.$summernote.summernote('code') + this.replyPart;
  256 | 
  257 |         this.replyPart = undefined;
  258 |         this.showQuoteButtonElement.parentElement.removeChild(this.showQuoteButtonElement);
  259 | 
  260 |         this.$summernote.summernote('code', value);
  261 |     }
  262 | 
  263 |     fetch() {
  264 |         const data = super.fetch();
  265 | 
  266 |         if (this.model.attributes.isHtml && this.replyPart) {
  267 |             if (data[this.name] == null) {
  268 |                 data[this.name] = '';
  269 |             }
  270 | 
  271 |             data[this.name] += this.replyPart;
  272 |         }
  273 | 
  274 |         if (this.model.attributes.isHtml) {
  275 |             data[this.name + 'Plain'] = this.htmlToPlain(data[this.name]);
  276 |         }
  277 | 
  278 |         return data;
  279 |     }
  280 | }
  281 | 
  282 | export default EmailBodyFieldView;
===== END FILE: client/src/views/email/fields/body.js =====

===== FILE: client/src/router.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | /** @module router */
   30 | 
   31 | import Backbone from 'backbone';
   32 | 
   33 | /**
   34 |  * On route.
   35 |  *
   36 |  * @event Backbone.Router#route
   37 |  * @param {string} name A route name.
   38 |  * @param {any[]} args Arguments.
   39 |  */
   40 | 
   41 | /**
   42 |  * After dispatch.
   43 |  *
   44 |  * @event module:router#routed
   45 |  * @param {{
   46 |  *   controller: string,
   47 |  *   action:string,
   48 |  *   options: Object.<string,*>,
   49 |  * }} data A route data.
   50 |  */
   51 | 
   52 | /**
   53 |  * Subscribe.
   54 |  *
   55 |  * @function on
   56 |  * @memberof module:router#
   57 |  * @param {string} event An event.
   58 |  * @param {function(*): void} callback A callback.
   59 |  */
   60 | 
   61 | /**
   62 |  * Subscribe once.
   63 |  *
   64 |  * @function once
   65 |  * @memberof module:router#
   66 |  * @param {string} event An event.
   67 |  * @param {function(): void} callback A callback.
   68 |  */
   69 | 
   70 | /**
   71 |  * Unsubscribe.
   72 |  *
   73 |  * @function off
   74 |  * @memberof module:router#
   75 |  * @param {string} event An event.
   76 |  */
   77 | 
   78 | /**
   79 |  * Trigger an event.
   80 |  *
   81 |  * @function trigger
   82 |  * @memberof module:router#
   83 |  * @param {string} event An event.
   84 |  */
   85 | 
   86 | // noinspection JSUnusedGlobalSymbols
   87 | /**
   88 |  * A router.
   89 |  *
   90 |  * @class
   91 |  * @mixes Espo.Events
   92 |  */
   93 | const Router = Backbone.Router.extend(/** @lends Router# */ {
   94 | 
   95 |     /**
   96 |      * @private
   97 |      */
   98 |     routeList: [
   99 |         {
  100 |             route: "clearCache",
  101 |             resolution: "clearCache"
  102 |         },
  103 |         {
  104 |             route: ":controller/view/:id/:options",
  105 |             resolution: "view"
  106 |         },
  107 |         {
  108 |             route: ":controller/view/:id",
  109 |             resolution: "view"
  110 |         },
  111 |         {
  112 |             route: ":controller/edit/:id/:options",
  113 |             resolution: "edit"
  114 |         },
  115 |         {
  116 |             route: ":controller/edit/:id",
  117 |             resolution: "edit"
  118 |         },
  119 |         {
  120 |             route: ":controller/create",
  121 |             resolution: "create"
  122 |         },
  123 |         {
  124 |             route: ":controller/related/:id/:link",
  125 |             resolution: "related"
  126 |         },
  127 |         {
  128 |             route: ":controller/:action/:options",
  129 |             resolution: "action",
  130 |             order: 100
  131 |         },
  132 |         {
  133 |             route: ":controller/:action",
  134 |             resolution: "action",
  135 |             order: 200
  136 |         },
  137 |         {
  138 |             route: ":controller",
  139 |             resolution: "defaultAction",
  140 |             order: 300
  141 |         },
  142 |         {
  143 |             route: "*actions",
  144 |             resolution: "home",
  145 |             order: 500
  146 |         },
  147 |     ],
  148 | 
  149 |     /**
  150 |      * @private
  151 |      */
  152 |     _bindRoutes: function() {},
  153 | 
  154 |     /**
  155 |      * @private
  156 |      */
  157 |     setupRoutes: function () {
  158 |         this.routeParams = {};
  159 | 
  160 |         if (this.options.routes) {
  161 |             const routeList = [];
  162 | 
  163 |             Object.keys(this.options.routes).forEach(route => {
  164 |                 const item = this.options.routes[route];
  165 | 
  166 |                 routeList.push({
  167 |                     route: route,
  168 |                     resolution: item.resolution || 'defaultRoute',
  169 |                     order: item.order || 0
  170 |                 });
  171 | 
  172 |                 this.routeParams[route] = item.params || {};
  173 |             });
  174 | 
  175 |             this.routeList = Espo.Utils.clone(this.routeList);
  176 | 
  177 |             routeList.forEach(item => {
  178 |                 this.routeList.push(item);
  179 |             });
  180 | 
  181 |             this.routeList = this.routeList.sort((v1, v2) => {
  182 |                 return (v1.order || 0) - (v2.order || 0);
  183 |             });
  184 |         }
  185 | 
  186 |         this.routeList.reverse().forEach(item => {
  187 |             this.route(item.route, item.resolution);
  188 |         });
  189 |     },
  190 | 
  191 |     /**
  192 |      * @private
  193 |      */
  194 |     _last: null,
  195 | 
  196 |     /**
  197 |      * Whether a confirm-leave-out was set.
  198 |      *
  199 |      * @public
  200 |      * @type {boolean}
  201 |      */
  202 |     confirmLeaveOut: false,
  203 | 
  204 |     /**
  205 |      * Whether back has been processed.
  206 |      *
  207 |      * @public
  208 |      * @type {boolean}
  209 |      */
  210 |     backProcessed: false,
  211 | 
  212 |     /**
  213 |      * @type {string}
  214 |      * @internal
  215 |      */
  216 |     confirmLeaveOutMessage: 'Are you sure?',
  217 | 
  218 |     /**
  219 |      * @type {string}
  220 |      * @internal
  221 |      */
  222 |     confirmLeaveOutConfirmText: 'Yes',
  223 | 
  224 |     /**
  225 |      * @type {string}
  226 |      * @internal
  227 |      */
  228 |     confirmLeaveOutCancelText: 'No',
  229 | 
  230 |     /**
  231 |      * @private
  232 |      */
  233 |     initialize: function (options) {
  234 |         this.options = options || {};
  235 |         this.setupRoutes();
  236 | 
  237 |         this._isReturn = false;
  238 |         this.history = [];
  239 | 
  240 |         let hashHistory = [window.location.hash];
  241 | 
  242 |         window.addEventListener('hashchange', () => {
  243 |             const hash = window.location.hash;
  244 | 
  245 |             if (
  246 |                 hashHistory.length > 1 &&
  247 |                 hashHistory[hashHistory.length - 2] === hash
  248 |             ) {
  249 |                 hashHistory = hashHistory.slice(0, -1);
  250 | 
  251 |                 this.backProcessed = true;
  252 |                 setTimeout(() => this.backProcessed = false, 50);
  253 | 
  254 |                 return;
  255 |             }
  256 | 
  257 |             hashHistory.push(hash);
  258 |         });
  259 | 
  260 |         this.on('route', () => {
  261 |             this.history.push(Backbone.history.fragment);
  262 |         });
  263 | 
  264 |         window.addEventListener('beforeunload', (e) => {
  265 |             e = e || window.event;
  266 | 
  267 |             if (this.confirmLeaveOut) {
  268 |                 e.preventDefault();
  269 | 
  270 |                 e.returnValue = this.confirmLeaveOutMessage;
  271 | 
  272 |                 return this.confirmLeaveOutMessage;
  273 |             }
  274 |         });
  275 |     },
  276 | 
  277 |     /**
  278 |      * Get a current URL.
  279 |      *
  280 |      * @returns {string}
  281 |      */
  282 |     getCurrentUrl: function () {
  283 |         return '#' + Backbone.history.fragment;
  284 |     },
  285 | 
  286 |     /**
  287 |      * @callback module:router~checkConfirmLeaveOutCallback
  288 |      */
  289 | 
  290 |     /**
  291 |      * Process confirm-leave-out.
  292 |      *
  293 |      * @param {module:router~checkConfirmLeaveOutCallback} callback Proceed if confirmed.
  294 |      * @param {Object|null} [context] A context.
  295 |      * @param {boolean} [navigateBack] To navigate back if not confirmed.
  296 |      */
  297 |     checkConfirmLeaveOut: function (callback, context, navigateBack) {
  298 |         if (this.confirmLeaveOutDisplayed) {
  299 |             this.navigateBack({trigger: false});
  300 | 
  301 |             this.confirmLeaveOutCanceled = true;
  302 | 
  303 |             return;
  304 |         }
  305 | 
  306 |         context = context || this;
  307 | 
  308 |         if (this.confirmLeaveOut) {
  309 |             this.confirmLeaveOutDisplayed = true;
  310 |             this.confirmLeaveOutCanceled = false;
  311 | 
  312 |             Espo.Ui.confirm(
  313 |                 this.confirmLeaveOutMessage,
  314 |                 {
  315 |                     confirmText: this.confirmLeaveOutConfirmText,
  316 |                     cancelText: this.confirmLeaveOutCancelText,
  317 |                     backdrop: true,
  318 |                     cancelCallback: () => {
  319 |                         this.confirmLeaveOutDisplayed = false;
  320 | 
  321 |                         if (navigateBack) {
  322 |                             this.navigateBack({trigger: false});
  323 |                         }
  324 |                     },
  325 |                 },
  326 |                 () => {
  327 |                     this.confirmLeaveOutDisplayed = false;
  328 |                     this.confirmLeaveOut = false;
  329 | 
  330 |                     if (!this.confirmLeaveOutCanceled) {
  331 |                         callback.call(context);
  332 |                     }
  333 |                 }
  334 |             );
  335 | 
  336 |             return;
  337 |         }
  338 | 
  339 |         callback.call(context);
  340 |     },
  341 | 
  342 |     /**
  343 |      * @private
  344 |      */
  345 |     route: function (route, name/*, callback*/) {
  346 |         const routeOriginal = route;
  347 | 
  348 |         if (!_.isRegExp(route)) {
  349 |             route = this._routeToRegExp(route);
  350 |         }
  351 | 
  352 |         let callback;
  353 | 
  354 |         // @todo Revise.
  355 |         /*if (_.isFunction(name)) {
  356 |             callback = name;
  357 |             name = '';
  358 |         }*/
  359 | 
  360 |         /*if (!callback) {
  361 |             callback = this['_' + name];
  362 |         }*/
  363 |         callback = this['_' + name];
  364 | 
  365 |         const router = this;
  366 | 
  367 |         Backbone.history.route(route, function (fragment) {
  368 |             const args = router._extractParameters(route, fragment);
  369 | 
  370 |             const options = {};
  371 | 
  372 |             if (name === 'defaultRoute') {
  373 |                 const keyList = [];
  374 | 
  375 |                 routeOriginal.split('/').forEach(key => {
  376 |                     if (key && key.indexOf(':') === 0) {
  377 |                         keyList.push(key.substr(1));
  378 |                     }
  379 |                 });
  380 | 
  381 |                 keyList.forEach((key, i) => {
  382 |                     options[key] = args[i];
  383 |                 });
  384 |             }
  385 | 
  386 |             // @todo Revise.
  387 |             router.execute(callback, args, name, routeOriginal, options);
  388 |             //if (router.execute(callback, args, name, routeOriginal, options) !== false) {
  389 |                 router.trigger.apply(router, ['route:' + name].concat(args));
  390 |                 router.trigger('route', name, args);
  391 |                 Backbone.history.trigger('route', router, name, args);
  392 |             //}
  393 |         });
  394 | 
  395 |         return this;
  396 |     },
  397 | 
  398 |     /**
  399 |      * @private
  400 |      */
  401 |     execute: function (callback, args, name, routeOriginal, options) {
  402 |         this.checkConfirmLeaveOut(() => {
  403 |             if (name === 'defaultRoute') {
  404 |                 this._defaultRoute(this.routeParams[routeOriginal], options);
  405 | 
  406 |                 return;
  407 |             }
  408 | 
  409 |             Backbone.Router.prototype.execute.call(this, callback, args, name);
  410 |         }, null, true);
  411 |     },
  412 | 
  413 |     /**
  414 |      * Navigate.
  415 |      *
  416 |      * @param {string} fragment An URL fragment.
  417 |      * @param {{
  418 |      *     trigger?: boolean,
  419 |      *     replace?: boolean,
  420 |      *     isReturn?: boolean,
  421 |      * }} [options] Options.
  422 |      */
  423 |     navigate: function (fragment, options = {}) {
  424 |         if (!options.trigger) {
  425 |             this.history.push(fragment);
  426 |         }
  427 | 
  428 |         if (options.isReturn) {
  429 |             this._isReturn = true;
  430 |         }
  431 | 
  432 |         return Backbone.Router.prototype.navigate.call(this, fragment, options);
  433 |     },
  434 | 
  435 |     /**
  436 |      * Navigate back.
  437 |      *
  438 |      * @param {Object} [options] Options: trigger, replace.
  439 |      */
  440 |     navigateBack: function (options) {
  441 |         let url;
  442 | 
  443 |         url = this.history.length > 1 ?
  444 |             this.history[this.history.length - 2] :
  445 |             this.history[0];
  446 | 
  447 |         this.navigate(url, options);
  448 |     },
  449 | 
  450 |     /**
  451 |      * @private
  452 |      */
  453 |     _parseOptionsParams: function (string) {
  454 |         if (!string) {
  455 |             return {};
  456 |         }
  457 | 
  458 |         if (string.indexOf('&') === -1 && string.indexOf('=') === -1) {
  459 |             return string;
  460 |         }
  461 | 
  462 |         const options = {};
  463 | 
  464 |         if (typeof string !== 'undefined') {
  465 |             string.split('&').forEach(item => {
  466 |                 const p = item.split('=');
  467 | 
  468 |                 options[p[0]] = true;
  469 | 
  470 |                 if (p.length > 1) {
  471 |                     options[p[0]] = p[1];
  472 |                 }
  473 |             });
  474 |         }
  475 | 
  476 |         return options;
  477 |     },
  478 | 
  479 |     /**
  480 |      * @private
  481 |      */
  482 |     _defaultRoute: function (params, options) {
  483 |         const controller = params.controller || options.controller;
  484 |         const action = params.action || options.action;
  485 | 
  486 |         this.dispatch(controller, action, options);
  487 |     },
  488 | 
  489 |     /**
  490 |      * @private
  491 |      */
  492 |     _record: function (controller, action, id, options) {
  493 |         options = this._parseOptionsParams(options);
  494 | 
  495 |         options.id = id;
  496 | 
  497 |         this.dispatch(controller, action, options);
  498 |     },
  499 | 
  500 |     /**
  501 |      * @private
  502 |      */
  503 |     _view: function (controller, id, options) {
  504 |         this._record(controller, 'view', id, options);
  505 |     },
  506 | 
  507 |     /**
  508 |      * @private
  509 |      */
  510 |     _edit: function (controller, id, options) {
  511 |         this._record(controller, 'edit', id, options);
  512 |     },
  513 | 
  514 |     /**
  515 |      * @private
  516 |      */
  517 |     _related: function (controller, id, link, options) {
  518 |         options = this._parseOptionsParams(options);
  519 | 
  520 |         options.id = id;
  521 |         options.link = link;
  522 | 
  523 |         this.dispatch(controller, 'related', options);
  524 |     },
  525 | 
  526 |     /**
  527 |      * @private
  528 |      */
  529 |     _create: function (controller, options) {
  530 |         this._record(controller, 'create', null, options);
  531 |     },
  532 | 
  533 |     /**
  534 |      * @private
  535 |      */
  536 |     _action: function (controller, action, options) {
  537 |         this.dispatch(controller, action, this._parseOptionsParams(options));
  538 |     },
  539 | 
  540 |     /**
  541 |      * @private
  542 |      */
  543 |     _defaultAction: function (controller) {
  544 |         this.dispatch(controller, null);
  545 |     },
  546 | 
  547 |     /**
  548 |      * @private
  549 |      */
  550 |     _home: function () {
  551 |         this.dispatch('Home', null);
  552 |     },
  553 | 
  554 |     /**
  555 |      * @private
  556 |      */
  557 |     _clearCache: function () {
  558 |         this.dispatch(null, 'clearCache');
  559 |     },
  560 | 
  561 |     /**
  562 |      * Process `logout` route.
  563 |      */
  564 |     logout: function () {
  565 |         this.dispatch(null, 'logout');
  566 | 
  567 |         this.navigate('', {trigger: false});
  568 |     },
  569 | 
  570 |     /**
  571 |      * Dispatch a controller action.
  572 |      *
  573 |      * @param {string|null} [controller] A controller.
  574 |      * @param {string|null} [action] An action.
  575 |      * @param {Object} [options] Options.
  576 |      * @fires module:router#routed
  577 |      */
  578 |     dispatch: function (controller, action, options) {
  579 |         if (this._isReturn) {
  580 |             options = {...options};
  581 |             options.isReturn = true;
  582 | 
  583 |             this._isReturn = false;
  584 |         }
  585 | 
  586 |         const o = {
  587 |             controller: controller,
  588 |             action: action,
  589 |             options: options,
  590 |         };
  591 | 
  592 |         if (controller && /[a-z]/.test(controller[0])) {
  593 |             o.controllerClassName = controller;
  594 |             delete o.controller;
  595 |         }
  596 | 
  597 |         this._last = o;
  598 | 
  599 |         this.trigger('routed', o);
  600 |     },
  601 | 
  602 |     /**
  603 |      * Get the last route data.
  604 |      *
  605 |      * @returns {Object}
  606 |      */
  607 |     getLast: function () {
  608 |         return this._last;
  609 |     },
  610 | });
  611 | 
  612 | export default Router;
  613 | 
  614 | function isIOS9UIWebView() {
  615 |     const userAgent = window.navigator.userAgent;
  616 | 
  617 |     return /(iPhone|iPad|iPod).* OS 9_\d/.test(userAgent) && !/Version\/9\./.test(userAgent);
  618 | }
  619 | 
  620 | // Fixes issue that navigate with {trigger: false} fired
  621 | // route change if there's a whitespace character.
  622 | Backbone.history.getHash = function (window) {
  623 |     const match = (window || this).location.href.match(/#(.*)$/);
  624 | 
  625 |     return match ? this.decodeFragment(match[1]) : '';
  626 | };
  627 | 
  628 | // Override `backbone.history.loadUrl()` and `backbone.history.navigate()`
  629 | // to fix the navigation issue (`location.hash` not changed immediately) on iOS9.
  630 | if (isIOS9UIWebView()) {
  631 |     Backbone.history.loadUrl = function (fragment, oldHash) {
  632 |         fragment = this.fragment = this.getFragment(fragment);
  633 | 
  634 |         return _.any(this.handlers, function (handler) {
  635 |             if (handler.route.test(fragment)) {
  636 |                 function runCallback() {
  637 |                     handler.callback(fragment);
  638 |                 }
  639 | 
  640 |                 function wait() {
  641 |                     if (oldHash === location.hash) {
  642 |                         window.setTimeout(wait, 50);
  643 |                     } else {
  644 |                         runCallback();
  645 |                     }
  646 |                 }
  647 | 
  648 |                 wait();
  649 | 
  650 |                 return true;
  651 |             }
  652 |         });
  653 |     };
  654 | 
  655 |     Backbone.history.navigate = function (fragment, options) {
  656 |         const pathStripper = /#.*$/;
  657 | 
  658 |         if (!Backbone.History.started) {
  659 |             return false;
  660 |         }
  661 | 
  662 |         if (!options || options === true) {
  663 |             options = {
  664 |                 trigger: !!options
  665 |             };
  666 |         }
  667 | 
  668 |         let url = this.root + '#' + (fragment = this.getFragment(fragment || ''));
  669 | 
  670 |         fragment = fragment.replace(pathStripper, '');
  671 | 
  672 |         if (this.fragment === fragment) {
  673 |             return;
  674 |         }
  675 | 
  676 |         this.fragment = fragment;
  677 | 
  678 |         if (fragment === '' && url !== '/') {
  679 |             url = url.slice(0, -1);
  680 |         }
  681 | 
  682 |         const oldHash = location.hash;
  683 | 
  684 |         if (this._hasPushState) {
  685 |             this.history[options.replace ? 'replaceState' : 'pushState']({}, document.title, url);
  686 |         } else if (this._wantsHashChange) {
  687 |             this._updateHash(this.location, fragment, options.replace);
  688 | 
  689 |             if (
  690 |                 this.iframe &&
  691 |                 (fragment !== this.getFragment(this.getHash(this.iframe)))
  692 |             ) {
  693 |                 if (!options.replace) {
  694 |                     this.iframe.document.open().close();
  695 |                 }
  696 | 
  697 |                 this._updateHash(this.iframe.location, fragment, options.replace);
  698 |             }
  699 |         } else {
  700 |             return this.location.assign(url);
  701 |         }
  702 | 
  703 |         if (options.trigger) {
  704 |             return this.loadUrl(fragment, oldHash);
  705 |         }
  706 |     };
  707 | }
===== END FILE: client/src/router.js =====

===== FILE: client/src/views/admin/template-manager/index.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | import View from 'view';
   30 | 
   31 | export default class TemplateManagerIndexView extends View {
   32 | 
   33 |     template = 'admin/template-manager/index'
   34 | 
   35 |     data() {
   36 |         return {
   37 |             templateDataList: this.templateDataList,
   38 |         };
   39 |     }
   40 | 
   41 |     events = {
   42 |         /** @this TemplateManagerIndexView */
   43 |         'click [data-action="selectTemplate"]': function (e) {
   44 |             const name = $(e.currentTarget).data('name');
   45 | 
   46 |             this.getRouter().checkConfirmLeaveOut(() => {
   47 |                 this.selectTemplate(name);
   48 |             });
   49 |         }
   50 |     }
   51 | 
   52 |     setup() {
   53 |         this.templateDataList = [];
   54 | 
   55 |         const templateList = Object.keys(this.getMetadata().get(['app', 'templates']) || {});
   56 | 
   57 |         templateList.sort((v1, v2) => {
   58 |             return this.translate(v1, 'templates', 'Admin')
   59 |                 .localeCompare(this.translate(v2, 'templates', 'Admin'));
   60 |         });
   61 | 
   62 |         templateList.forEach(template =>{
   63 |             const defs = /** @type {Record} */
   64 |                 this.getMetadata().get(['app', 'templates', template]);
   65 | 
   66 |             if (defs.scopeListConfigParam || defs.scopeList) {
   67 |                 const scopeList = Espo.Utils
   68 |                     .clone(defs.scopeList || this.getConfig().get(defs.scopeListConfigParam) || []);
   69 | 
   70 |                 scopeList.sort((v1, v2) => {
   71 |                     return this.translate(v1, 'scopeNames')
   72 |                         .localeCompare(this.translate(v2, 'scopeNames'));
   73 |                 });
   74 | 
   75 |                 scopeList.forEach(scope => {
   76 |                     const o = {
   77 |                         name: `${template}_${scope}`,
   78 |                         text: this.translate(template, 'templates', 'Admin') + ' · ' +
   79 |                             this.translate(scope, 'scopeNames'),
   80 |                     };
   81 | 
   82 |                     this.templateDataList.push(o);
   83 |                 });
   84 | 
   85 |                 return;
   86 |             }
   87 | 
   88 |             const o = {
   89 |                 name: template,
   90 |                 text: this.translate(template, 'templates', 'Admin'),
   91 |             };
   92 | 
   93 |             this.templateDataList.push(o);
   94 |         });
   95 | 
   96 |         this.selectedTemplate = this.options.name;
   97 | 
   98 |         if (this.selectedTemplate) {
   99 |             this.once('after:render', () => {
  100 |                 this.selectTemplate(this.selectedTemplate, true);
  101 |             });
  102 |         }
  103 |     }
  104 | 
  105 |     selectTemplate(name) {
  106 |         this.selectedTemplate = name;
  107 | 
  108 |         this.getRouter().navigate('#Admin/templateManager/name=' + this.selectedTemplate, {trigger: false});
  109 | 
  110 |         this.createRecordView();
  111 | 
  112 |         this.$el.find('[data-action="selectTemplate"]')
  113 |             .removeClass('disabled')
  114 |             .removeAttr('disabled');
  115 | 
  116 |         this.$el.find(`[data-name="${name}"][data-action="selectTemplate"]`)
  117 |             .addClass('disabled')
  118 |             .attr('disabled', 'disabled');
  119 |     }
  120 | 
  121 |     createRecordView() {
  122 |         Espo.Ui.notify(' ... ');
  123 | 
  124 |         this.createView('record', 'views/admin/template-manager/edit', {
  125 |             selector: '.template-record',
  126 |             name: this.selectedTemplate,
  127 |         }, (view) => {
  128 |             view.render();
  129 | 
  130 |             Espo.Ui.notify(false);
  131 |             $(window).scrollTop(0);
  132 |         });
  133 |     }
  134 | 
  135 |     updatePageTitle() {
  136 |         this.setPageTitle(this.getLanguage().translate('Template Manager', 'labels', 'Admin'));
  137 |     }
  138 | }
===== END FILE: client/src/views/admin/template-manager/index.js =====

===== FILE: client/src/views/admin/template-manager/edit.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | import View from 'view';
   30 | import Model from 'model';
   31 | 
   32 | export default class TemplateManagerEditView extends View {
   33 | 
   34 |     template = 'admin/template-manager/edit'
   35 | 
   36 |     data() {
   37 |         return {
   38 |             title: this.title,
   39 |             hasSubject: this.hasSubject
   40 |         };
   41 |     }
   42 | 
   43 |     events = {
   44 |         /** @this TemplateManagerEditView */
   45 |         'click [data-action="save"]': function () {
   46 |             this.actionSave();
   47 |         },
   48 |         /** @this TemplateManagerEditView */
   49 |         'click [data-action="cancel"]': function () {
   50 |             this.actionCancel();
   51 |         },
   52 |         /** @this TemplateManagerEditView */
   53 |         'click [data-action="resetToDefault"]': function () {
   54 |             this.actionResetToDefault();
   55 |         },
   56 |         /** @this TemplateManagerEditView */
   57 |         'keydown.form': function (e) {
   58 |             const key = Espo.Utils.getKeyFromKeyEvent(e);
   59 | 
   60 |             if (key === 'Control+KeyS' || key === 'Control+Enter') {
   61 |                 this.actionSave();
   62 | 
   63 |                 e.preventDefault();
   64 |                 e.stopPropagation();
   65 |             }
   66 |         },
   67 |     }
   68 | 
   69 |     setup() {
   70 |         this.wait(true);
   71 | 
   72 |         this.fullName = this.options.name;
   73 | 
   74 |         this.name = this.fullName;
   75 |         this.scope = null;
   76 | 
   77 |         const arr = this.fullName.split('_');
   78 | 
   79 |         if (arr.length > 1) {
   80 |             this.scope = arr[1];
   81 |             this.name = arr[0];
   82 |         }
   83 | 
   84 |         this.hasSubject = !this.getMetadata().get(['app', 'templates', this.name, 'noSubject']);
   85 | 
   86 |         this.title = this.translate(this.name, 'templates', 'Admin');
   87 |         if (this.scope) {
   88 |             this.title += ' · ' + this.translate(this.scope, 'scopeNames');
   89 |         }
   90 | 
   91 |         this.attributes = {};
   92 | 
   93 |         Espo.Ajax.getRequest('TemplateManager/action/getTemplate', {
   94 |             name: this.name,
   95 |             scope: this.scope
   96 |         }).then(data => {
   97 |             const model = this.model = new Model();
   98 | 
   99 |             model.name = 'TemplateManager';
  100 |             model.set('body', data.body);
  101 |             this.attributes.body = data.body;
  102 | 
  103 |             if (this.hasSubject) {
  104 |                 model.set('subject', data.subject);
  105 |                 this.attributes.subject = data.subject;
  106 |              }
  107 | 
  108 |             this.listenTo(model, 'change', () => {
  109 |                 this.setConfirmLeaveOut(true);
  110 |             });
  111 | 
  112 |             this.createView('bodyField', 'views/admin/template-manager/fields/body', {
  113 |                 name: 'body',
  114 |                 model: model,
  115 |                 selector: '.body-field',
  116 |                 mode: 'edit'
  117 |             });
  118 | 
  119 |             if (this.hasSubject) {
  120 |                 this.createView('subjectField', 'views/fields/varchar', {
  121 |                     name: 'subject',
  122 |                     model: model,
  123 |                     selector: '.subject-field',
  124 |                     mode: 'edit'
  125 |                 });
  126 |             }
  127 | 
  128 |             this.wait(false);
  129 |         });
  130 |     }
  131 | 
  132 |     setConfirmLeaveOut(value) {
  133 |         this.getRouter().confirmLeaveOut = value;
  134 |     }
  135 | 
  136 |     afterRender() {
  137 |         this.$save = this.$el.find('button[data-action="save"]');
  138 |         this.$cancel = this.$el.find('button[data-action="cancel"]');
  139 |         this.$resetToDefault = this.$el.find('button[data-action="resetToDefault"]');
  140 |     }
  141 | 
  142 |     actionSave() {
  143 |         this.$save.addClass('disabled').attr('disabled');
  144 |         this.$cancel.addClass('disabled').attr('disabled');
  145 |         this.$resetToDefault.addClass('disabled').attr('disabled');
  146 | 
  147 |         const bodyFieldView = /** @type {import('views/fields/base').default} */
  148 |             this.getView('bodyField');
  149 | 
  150 |         bodyFieldView.fetchToModel();
  151 | 
  152 |         const data = {
  153 |             name: this.name,
  154 |             body: this.model.get('body'),
  155 |         };
  156 | 
  157 |         if (this.scope) {
  158 |             data.scope = this.scope;
  159 |         }
  160 | 
  161 |         if (this.hasSubject) {
  162 |             const subjectFieldView = /** @type {import('views/fields/base').default} */
  163 |                 this.getView('subjectField');
  164 | 
  165 |             subjectFieldView.fetchToModel();
  166 | 
  167 |             data.subject = this.model.get('subject');
  168 |         }
  169 | 
  170 |         Espo.Ui.notify(this.translate('saving', 'messages'));
  171 | 
  172 |         Espo.Ajax.postRequest('TemplateManager/action/saveTemplate', data)
  173 |             .then(() => {
  174 |                 this.setConfirmLeaveOut(false);
  175 | 
  176 |                 this.attributes.body = data.body;
  177 |                 this.attributes.subject = data.subject;
  178 | 
  179 |                 this.$save.removeClass('disabled').removeAttr('disabled');
  180 |                 this.$cancel.removeClass('disabled').removeAttr('disabled');
  181 |                 this.$resetToDefault.removeClass('disabled').removeAttr('disabled');
  182 | 
  183 |                 Espo.Ui.success(this.translate('Saved'));
  184 |             })
  185 |             .catch(() => {
  186 |                 this.$save.removeClass('disabled').removeAttr('disabled');
  187 |                 this.$cancel.removeClass('disabled').removeAttr('disabled');
  188 |                 this.$resetToDefault.removeClass('disabled').removeAttr('disabled');
  189 |             });
  190 |     }
  191 | 
  192 |     actionCancel() {
  193 |         this.model.set('subject', this.attributes.subject);
  194 |         this.model.set('body', this.attributes.body);
  195 | 
  196 |         this.setConfirmLeaveOut(false);
  197 |     }
  198 | 
  199 |     actionResetToDefault() {
  200 |         this.confirm(this.translate('confirmation', 'messages'), () => {
  201 |             this.$save.addClass('disabled').attr('disabled');
  202 |             this.$cancel.addClass('disabled').attr('disabled');
  203 |             this.$resetToDefault.addClass('disabled').attr('disabled');
  204 | 
  205 |             const data = {
  206 |                 name: this.name,
  207 |                 body: this.model.get('body'),
  208 |             };
  209 | 
  210 |             if (this.scope) {
  211 |                 data.scope = this.scope;
  212 |             }
  213 | 
  214 |             Espo.Ui.notify(' ... ');
  215 | 
  216 |             Espo.Ajax.postRequest('TemplateManager/action/resetTemplate', data)
  217 |                 .then(returnData => {
  218 |                     this.$save.removeClass('disabled').removeAttr('disabled');
  219 |                     this.$cancel.removeClass('disabled').removeAttr('disabled');
  220 |                     this.$resetToDefault.removeClass('disabled').removeAttr('disabled');
  221 | 
  222 |                     this.attributes.body = returnData.body;
  223 |                     this.attributes.subject = returnData.subject;
  224 | 
  225 |                     this.model.set('subject', returnData.subject);
  226 |                     this.model.set('body', returnData.body);
  227 |                     this.setConfirmLeaveOut(false);
  228 | 
  229 |                     Espo.Ui.notify(false);
  230 |                 })
  231 |                 .catch(() => {
  232 |                     this.$save.removeClass('disabled').removeAttr('disabled');
  233 |                     this.$cancel.removeClass('disabled').removeAttr('disabled');
  234 |                     this.$resetToDefault.removeClass('disabled').removeAttr('disabled');
  235 |                 });
  236 |         });
  237 |     }
  238 | }
===== END FILE: client/src/views/admin/template-manager/edit.js =====

===== FILE: client/res/templates/admin/template-manager/edit.tpl =====
    1 | <div class="page-header">
    2 |     <h4>{{{title}}}</h4>
    3 | </div>
    4 | 
    5 | <div class="button-container">
    6 |     <div class="btn-group">
    7 |         <button class="btn btn-primary btn-xs-wide" data-action="save">{{translate 'Save'}}</button>
    8 |         <button class="btn btn-default btn-xs-wide" data-action="cancel">{{translate 'Cancel'}}</button>
    9 |         <button class="btn btn-default btn-xs-wide" data-action="resetToDefault"
   10 |             >{{translate 'Reset to Default' scope='Admin'}}</button>
   11 |     </div>
   12 | </div>
   13 | 
   14 | <div class="panel panel-default">
   15 |     <div class="panel-body panel-body-form">
   16 |         {{#if hasSubject}}
   17 |             <div class="row">
   18 |                 <div class="cell col-sm-12 form-group">
   19 |                     <div class="field subject-field">{{{subjectField}}}</div>
   20 |                 </div>
   21 |             </div>
   22 |         {{/if}}
   23 |         <div class="row">
   24 |             <div class="cell col-sm-12 form-group">
   25 |                 <div class="field body-field">{{{bodyField}}}</div>
   26 |             </div>
   27 |         </div>
   28 |     </div>
   29 | </div>
===== END FILE: client/res/templates/admin/template-manager/edit.tpl =====

===== FILE: client/res/templates/fields/text/detail.tpl =====
    1 | {{#if isNotEmpty}}
    2 | <div
    3 |     class="complex-text-container{{#if isCut}} cut{{/if}}"
    4 |     {{#if cutHeight}} style="max-height: {{cutHeight}}px;"{{/if}}
    5 | >
    6 |     <div class="complex-text">{{#unless displayRawText}}{{#if htmlValue}}{{{htmlValue}}}{{else}}{{complexText value}}{{/if}}{{else}}{{breaklines value}}{{/unless}}</div>
    7 | </div>
    8 | {{#if isCut}}
    9 | <div class="see-more-container hidden">
   10 |     <a
   11 |         role="button"
   12 |         tabindex="0"
   13 |         data-action="seeMoreText"
   14 |     ><span class="fas fa-sm fa-chevron-down"></span> <span class="text">{{translate 'See more'}}</span></a>
   15 | </div>
   16 | {{/if}}
   17 | {{else}}
   18 |     {{#if valueIsSet}}<span class="none-value">{{translate 'None'}}</span>{{else}}
   19 |     <span class="loading-value"></span>{{/if}}
   20 | {{/if}}
===== END FILE: client/res/templates/fields/text/detail.tpl =====

===== FILE: client/res/templates/fields/wysiwyg/detail.tpl =====
    1 | {{#unless isPlain}}
    2 |     {{#if useIframe}}
    3 |     <div class="wysiwyg-iframe-container">
    4 |         <iframe frameborder="0" style="width: 100%; overflow-x: hidden; overflow-y: hidden;" class="hidden wysiwyg"></iframe>
    5 |     </div>
    6 |     {{else}}
    7 |     <div class="html-container">{{{value}}}</div>
    8 |     {{/if}}
    9 | {{else}}
   10 | <div class="plain complex-text hidden">{{complexText value}}</div>
   11 | {{/unless}}
   12 | {{#unless isNotEmpty}}{{#if valueIsSet}}<span class="none-value">{{translate 'None'}}</span>{{/if}}{{/unless}}
===== END FILE: client/res/templates/fields/wysiwyg/detail.tpl =====

===== FILE: application/Espo/Core/Controllers/RecordBase.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Controllers;
   31 | 
   32 | use Espo\Core\Exceptions\Conflict;
   33 | use Espo\Core\Exceptions\Error;
   34 | use Espo\Core\Exceptions\Forbidden;
   35 | use Espo\Core\Exceptions\BadRequest;
   36 | use Espo\Core\Exceptions\ForbiddenSilent;
   37 | use Espo\Core\Exceptions\NotFound;
   38 | use Espo\Core\Exceptions\NotFoundSilent;
   39 | use Espo\Core\Record\ServiceContainer as RecordServiceContainer;
   40 | use Espo\Core\Record\SearchParamsFetcher;
   41 | use Espo\Core\Record\CreateParamsFetcher;
   42 | use Espo\Core\Record\ReadParamsFetcher;
   43 | use Espo\Core\Record\UpdateParamsFetcher;
   44 | use Espo\Core\Record\DeleteParamsFetcher;
   45 | use Espo\Core\Record\FindParamsFetcher;
   46 | use Espo\Core\Record\Service as RecordService;
   47 | use Espo\Core\Container;
   48 | use Espo\Core\Acl;
   49 | use Espo\Core\AclManager;
   50 | use Espo\Core\Utils\Config;
   51 | use Espo\Core\Utils\Metadata;
   52 | use Espo\Core\ServiceFactory;
   53 | use Espo\Core\Api\Request;
   54 | use Espo\Core\Api\Response;
   55 | use Espo\Core\Select\SearchParams;
   56 | use Espo\Core\Di;
   57 | use Espo\Entities\User;
   58 | use Espo\Entities\Preferences;
   59 | use Espo\ORM\Entity;
   60 | use Espo\ORM\EntityManager;
   61 | 
   62 | use stdClass;
   63 | 
   64 | class RecordBase extends Base implements
   65 | 
   66 |     Di\EntityManagerAware,
   67 |     Di\InjectableFactoryAware
   68 | {
   69 |     use Di\EntityManagerSetter;
   70 |     use Di\InjectableFactorySetter;
   71 | 
   72 |     /** @var string */
   73 |     public static $defaultAction = 'list';
   74 | 
   75 |     /** @var RecordServiceContainer */
   76 |     protected $recordServiceContainer;
   77 |     /** @var Config */
   78 |     protected $config;
   79 |     /** @var User */
   80 |     protected $user;
   81 |     /** @var Acl */
   82 |     protected $acl;
   83 | 
   84 |     /**
   85 |      * @deprecated
   86 |      * @var EntityManager
   87 |      */
   88 |     protected $entityManager;
   89 | 
   90 |     public function __construct(
   91 |         protected SearchParamsFetcher $searchParamsFetcher,
   92 |         protected CreateParamsFetcher $createParamsFetcher,
   93 |         protected ReadParamsFetcher $readParamsFetcher,
   94 |         protected UpdateParamsFetcher $updateParamsFetcher,
   95 |         protected DeleteParamsFetcher $deleteParamsFetcher,
   96 |         RecordServiceContainer $recordServiceContainer,
   97 |         protected FindParamsFetcher $findParamsFetcher,
   98 |         Config $config,
   99 |         User $user,
  100 |         Acl $acl,
  101 |         // Parameters below are for backward compatibility.
  102 |         Container $container,
  103 |         AclManager $aclManager,
  104 |         Preferences $preferences,
  105 |         Metadata $metadata,
  106 |         ServiceFactory $serviceFactory
  107 |     ) {
  108 |         $this->recordServiceContainer = $recordServiceContainer;
  109 |         $this->config = $config;
  110 |         $this->user = $user;
  111 |         $this->acl = $acl;
  112 | 
  113 |         parent::__construct(
  114 |             $container,
  115 |             $user,
  116 |             $acl,
  117 |             $aclManager,
  118 |             $config,
  119 |             $preferences,
  120 |             $metadata,
  121 |             $serviceFactory
  122 |         );
  123 |     }
  124 | 
  125 |     protected function getEntityType(): string
  126 |     {
  127 |         return $this->name;
  128 |     }
  129 | 
  130 |     /**
  131 |      * @return RecordService<Entity>
  132 |      */
  133 |     protected function getRecordService(?string $entityType = null): RecordService
  134 |     {
  135 |         return $this->recordServiceContainer->get($entityType ?? $this->getEntityType());
  136 |     }
  137 | 
  138 |     /**
  139 |      * Read a record.
  140 |      *
  141 |      * @throws NotFoundSilent
  142 |      * @throws ForbiddenSilent
  143 |      * @throws BadRequest
  144 |      * @throws Forbidden
  145 |      * @noinspection PhpUnusedParameterInspection
  146 |      */
  147 |     public function getActionRead(Request $request, Response $response): stdClass
  148 |     {
  149 |         if (method_exists($this, 'actionRead')) {
  150 |             // For backward compatibility.
  151 |             return (object) $this->actionRead($request->getRouteParams(), $request->getParsedBody(), $request);
  152 |         }
  153 | 
  154 |         $id = $request->getRouteParam('id');
  155 |         $params = $this->readParamsFetcher->fetch($request);
  156 | 
  157 |         if (!$id) {
  158 |             throw new BadRequest("No ID.");
  159 |         }
  160 | 
  161 |         $entity = $this->getRecordService()->read($id, $params);
  162 | 
  163 |         return $entity->getValueMap();
  164 |     }
  165 | 
  166 |     /**
  167 |      * Create a record.
  168 |      *
  169 |      * @throws Forbidden
  170 |      * @throws Conflict
  171 |      * @throws BadRequest
  172 |      */
  173 |     public function postActionCreate(Request $request, Response $response): stdClass
  174 |     {
  175 |         if (method_exists($this, 'actionCreate')) {
  176 |             // For backward compatibility.
  177 |             return (object) $this->actionCreate($request->getRouteParams(), $request->getParsedBody(), $request);
  178 |         }
  179 | 
  180 |         $data = $request->getParsedBody();
  181 |         $params = $this->createParamsFetcher->fetch($request);
  182 | 
  183 |         $entity = $this->getRecordService()->create($data, $params);
  184 | 
  185 |         return $entity->getValueMap();
  186 |     }
  187 | 
  188 |     /**
  189 |      * @throws BadRequest
  190 |      * @throws NotFound
  191 |      * @throws Forbidden
  192 |      * @throws Conflict
  193 |      * @noinspection PhpUnused
  194 |      */
  195 |     public function patchActionUpdate(Request $request, Response $response): stdClass
  196 |     {
  197 |         return $this->putActionUpdate($request, $response);
  198 |     }
  199 | 
  200 |     /**
  201 |      * Update a record.
  202 |      *
  203 |      * @throws BadRequest
  204 |      * @throws NotFound
  205 |      * @throws Forbidden
  206 |      * @throws Conflict
  207 |      * @noinspection PhpUnusedParameterInspection
  208 |      */
  209 |     public function putActionUpdate(Request $request, Response $response): stdClass
  210 |     {
  211 |         if (method_exists($this, 'actionUpdate')) {
  212 |             // For backward compatibility.
  213 |             return (object) $this->actionUpdate($request->getRouteParams(), $request->getParsedBody(), $request);
  214 |         }
  215 | 
  216 |         $id = $request->getRouteParam('id');
  217 |         $data = $request->getParsedBody();
  218 | 
  219 |         if (!$id) {
  220 |             throw new BadRequest("No ID.");
  221 |         }
  222 | 
  223 |         $params = $this->updateParamsFetcher->fetch($request);
  224 | 
  225 |         $entity = $this->getRecordService()->update($id, $data, $params);
  226 | 
  227 |         return $entity->getValueMap();
  228 |     }
  229 | 
  230 |     /**
  231 |      * List records.
  232 |      *
  233 |      * @throws Forbidden
  234 |      * @throws BadRequest
  235 |      * @throws Error
  236 |      */
  237 |     public function getActionList(Request $request, Response $response): stdClass
  238 |     {
  239 |         if (method_exists($this, 'actionList')) {
  240 |             // For backward compatibility.
  241 |             return (object) $this->actionList($request->getRouteParams(), $request->getParsedBody(), $request);
  242 |         }
  243 | 
  244 |         $searchParams = $this->fetchSearchParamsFromRequest($request);
  245 |         $findParams = $this->findParamsFetcher->fetch($request);
  246 | 
  247 |         $recordCollection = $this->getRecordService()->find($searchParams, $findParams);
  248 | 
  249 |         return (object) [
  250 |             'total' => $recordCollection->getTotal(),
  251 |             'list' => $recordCollection->getValueMapList(),
  252 |         ];
  253 |     }
  254 | 
  255 |     /**
  256 |      * Delete a record.
  257 |      *
  258 |      * @throws Forbidden
  259 |      * @throws BadRequest
  260 |      * @throws NotFound
  261 |      * @throws Conflict
  262 |      * @noinspection PhpUnusedParameterInspection
  263 |      */
  264 |     public function deleteActionDelete(Request $request, Response $response): bool
  265 |     {
  266 |         if (method_exists($this, 'actionDelete')) {
  267 |             // For backward compatibility.
  268 |             return $this->actionDelete($request->getRouteParams(), $request->getParsedBody(), $request);
  269 |         }
  270 | 
  271 |         $id = $request->getRouteParam('id');
  272 |         $params = $this->deleteParamsFetcher->fetch($request);
  273 | 
  274 |         if (!$id) {
  275 |             throw new BadRequest("No ID.");
  276 |         }
  277 | 
  278 |         $this->getRecordService()->delete($id, $params);
  279 | 
  280 |         return true;
  281 |     }
  282 | 
  283 |     /**
  284 |      * @throws BadRequest
  285 |      * @throws Forbidden
  286 |      */
  287 |     protected function fetchSearchParamsFromRequest(Request $request): SearchParams
  288 |     {
  289 |         return $this->searchParamsFetcher->fetch($request);
  290 |     }
  291 | 
  292 |     /**
  293 |      * @throws BadRequest
  294 |      * @throws Forbidden
  295 |      * @throws NotFound
  296 |      * @throws ForbiddenSilent
  297 |      * @noinspection PhpUnused
  298 |      */
  299 |     public function postActionGetDuplicateAttributes(Request $request): stdClass
  300 |     {
  301 |         $id = $request->getParsedBody()->id ?? null;
  302 | 
  303 |         if (!$id) {
  304 |             throw new BadRequest();
  305 |         }
  306 | 
  307 |         return $this->getRecordService()->getDuplicateAttributes($id);
  308 |     }
  309 | 
  310 |     /**
  311 |      * @throws BadRequest
  312 |      * @throws Forbidden
  313 |      * @throws NotFound
  314 |      * @noinspection PhpUnused
  315 |      */
  316 |     public function postActionRestoreDeleted(Request $request): bool
  317 |     {
  318 |         if (!$this->user->isAdmin()) {
  319 |             throw new Forbidden();
  320 |         }
  321 | 
  322 |         $id = $request->getParsedBody()->id ?? null;
  323 | 
  324 |         if (!$id) {
  325 |             throw new BadRequest();
  326 |         }
  327 | 
  328 |         $this->getRecordService()->restoreDeleted($id);
  329 | 
  330 |         return true;
  331 |     }
  332 | 
  333 |     /**
  334 |      * @deprecated
  335 |      * @return EntityManager
  336 |      */
  337 |     protected function getEntityManager()
  338 |     {
  339 |         return $this->entityManager;
  340 |     }
  341 | }
===== END FILE: application/Espo/Core/Controllers/RecordBase.php =====

===== FILE: application/Espo/Core/Select/SelectBuilder.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Select;
   31 | 
   32 | use Espo\Core\Exceptions\BadRequest;
   33 | use Espo\Core\Exceptions\Forbidden;
   34 | use Espo\Core\Select\Applier\Factory as ApplierFactory;
   35 | use Espo\Core\Select\Where\Params as WhereParams;
   36 | use Espo\Core\Select\Where\Item as WhereItem;
   37 | use Espo\Core\Select\Order\Params as OrderParams;
   38 | use Espo\Core\Select\Text\FilterParams as TextFilterParams;
   39 | use Espo\Core\Select\Where\Applier as WhereApplier;
   40 | use Espo\Core\Select\Select\Applier as SelectApplier;
   41 | use Espo\Core\Select\Order\Applier as OrderApplier;
   42 | use Espo\Core\Select\AccessControl\Applier as AccessControlFilterApplier;
   43 | use Espo\Core\Select\Primary\Applier as PrimaryFilterApplier;
   44 | use Espo\Core\Select\Bool\Applier as BoolFilterListApplier;
   45 | use Espo\Core\Select\Text\Applier as TextFilterApplier;
   46 | use Espo\Core\Select\Applier\Appliers\Limit as LimitApplier;
   47 | use Espo\Core\Select\Applier\Appliers\Additional as AdditionalApplier;
   48 | 
   49 | use Espo\ORM\Query\Select as Query;
   50 | use Espo\ORM\Query\SelectBuilder as QueryBuilder;
   51 | 
   52 | use Espo\Entities\User;
   53 | 
   54 | use LogicException;
   55 | 
   56 | /**
   57 |  * Builds select queries for ORM. Applies search parameters(passed from front-end),
   58 |  * ACL restrictions, filters, etc.
   59 |  */
   60 | class SelectBuilder
   61 | {
   62 |     private ?string $entityType = null;
   63 |     private ?OrmSelectBuilder $queryBuilder = null;
   64 |     private ?Query $sourceQuery = null;
   65 |     private ?SearchParams $searchParams = null;
   66 |     private bool $applyAccessControlFilter = false;
   67 |     private bool $applyDefaultOrder = false;
   68 |     private ?string $textFilter = null;
   69 |     private ?string $primaryFilter = null;
   70 |     /** @var string[] */
   71 |     private array $boolFilterList = [];
   72 |     /** @var WhereItem[] */
   73 |     private array $whereItemList = [];
   74 |     private bool $applyWherePermissionCheck = false;
   75 |     private bool $applyComplexExpressionsForbidden = false;
   76 |     /** @var class-string<Applier\AdditionalApplier>[]  */
   77 |     private array $additionalApplierClassNameList = [];
   78 | 
   79 |     public function __construct(
   80 |         private User $user,
   81 |         private ApplierFactory $applierFactory
   82 |     ) {}
   83 | 
   84 |     /**
   85 |      * Specify an entity type to select from.
   86 |      */
   87 |     public function from(string $entityType): self
   88 |     {
   89 |         if ($this->sourceQuery) {
   90 |             throw new LogicException("Can't call 'from' after 'clone'.");
   91 |         }
   92 | 
   93 |         $this->entityType = $entityType;
   94 | 
   95 |         return $this;
   96 |     }
   97 | 
   98 |     /**
   99 |      * Start building from an existing select query.
  100 |      */
  101 |     public function clone(Query $query): self
  102 |     {
  103 |         if ($this->entityType && $this->entityType !== $query->getFrom()) {
  104 |             throw new LogicException("Not matching entity type.");
  105 |         }
  106 | 
  107 |         $this->entityType = $query->getFrom();
  108 |         $this->sourceQuery = $query;
  109 | 
  110 |         return $this;
  111 |     }
  112 | 
  113 |     /**
  114 |      * Build a result query.
  115 |      *
  116 |      * @throws Forbidden
  117 |      * @throws BadRequest
  118 |      */
  119 |     public function build(): Query
  120 |     {
  121 |         return $this->buildQueryBuilder()->build();
  122 |     }
  123 | 
  124 |     /**
  125 |      * Build an ORM query builder. Used to continue building but by means of ORM.
  126 |      *
  127 |      * @throws Forbidden
  128 |      * @throws BadRequest
  129 |      */
  130 |     public function buildQueryBuilder(): QueryBuilder
  131 |     {
  132 |         $this->queryBuilder = new OrmSelectBuilder();
  133 | 
  134 |         if (!$this->entityType) {
  135 |             throw new LogicException("No entity type.");
  136 |         }
  137 | 
  138 |         if ($this->sourceQuery) {
  139 |             $this->queryBuilder->clone($this->sourceQuery);
  140 |         } else {
  141 |             $this->queryBuilder->from($this->entityType);
  142 |         }
  143 | 
  144 |         $this->applyFromSearchParams();
  145 | 
  146 |         if (count($this->whereItemList)) {
  147 |             $this->applyWhereItemList();
  148 |         }
  149 | 
  150 |         if ($this->applyDefaultOrder) {
  151 |             $this->applyDefaultOrder();
  152 |         }
  153 | 
  154 |         if ($this->primaryFilter) {
  155 |             $this->applyPrimaryFilter();
  156 |         }
  157 | 
  158 |         if (count($this->boolFilterList)) {
  159 |             $this->applyBoolFilterList();
  160 |         }
  161 | 
  162 |         if ($this->textFilter) {
  163 |             $this->applyTextFilter();
  164 |         }
  165 | 
  166 |         if ($this->applyAccessControlFilter) {
  167 |             $this->applyAccessControlFilter();
  168 |         }
  169 | 
  170 |         $this->applyAdditional();
  171 | 
  172 |         /** @var QueryBuilder */
  173 |         return $this->queryBuilder;
  174 |     }
  175 | 
  176 |     /**
  177 |      * Switch a user for whom a select query will be built.
  178 |      */
  179 |     public function forUser(User $user): self
  180 |     {
  181 |         $this->user = $user;
  182 | 
  183 |         return $this;
  184 |     }
  185 | 
  186 |     /**
  187 |      * Apply search parameters.
  188 |      *
  189 |      * Note: If there's no order set in the search parameters then a default order will be applied.
  190 |      */
  191 |     public function withSearchParams(SearchParams $searchParams): self
  192 |     {
  193 |         $this->searchParams = $searchParams;
  194 | 
  195 |         $this->withBoolFilterList(
  196 |             $searchParams->getBoolFilterList()
  197 |         );
  198 | 
  199 |         $primaryFilter = $searchParams->getPrimaryFilter();
  200 | 
  201 |         if ($primaryFilter) {
  202 |             $this->withPrimaryFilter($primaryFilter);
  203 |         }
  204 | 
  205 |         $textFilter = $searchParams->getTextFilter();
  206 | 
  207 |         if ($textFilter !== null) {
  208 |             $this->withTextFilter($textFilter);
  209 |         }
  210 | 
  211 |         return $this;
  212 |     }
  213 | 
  214 |     /**
  215 |      * Apply maximum restrictions for a user.
  216 |      */
  217 |     public function withStrictAccessControl(): self
  218 |     {
  219 |         $this->withAccessControlFilter();
  220 |         $this->withWherePermissionCheck();
  221 |         $this->withComplexExpressionsForbidden();
  222 | 
  223 |         return $this;
  224 |     }
  225 | 
  226 |     /**
  227 |      * Apply an access control filter.
  228 |      */
  229 |     public function withAccessControlFilter(): self
  230 |     {
  231 |         $this->applyAccessControlFilter = true;
  232 | 
  233 |         return $this;
  234 |     }
  235 | 
  236 |     /**
  237 |      * Apply a default order.
  238 |      */
  239 |     public function withDefaultOrder(): self
  240 |     {
  241 |         $this->applyDefaultOrder = true;
  242 | 
  243 |         return $this;
  244 |     }
  245 | 
  246 |     /**
  247 |      * Check permissions to where items.
  248 |      */
  249 |     public function withWherePermissionCheck(): self
  250 |     {
  251 |         $this->applyWherePermissionCheck = true;
  252 | 
  253 |         return $this;
  254 |     }
  255 | 
  256 |     /**
  257 |      * Forbid complex expression usage.
  258 |      */
  259 |     public function withComplexExpressionsForbidden(): self
  260 |     {
  261 |         $this->applyComplexExpressionsForbidden = true;
  262 | 
  263 |         return $this;
  264 |     }
  265 | 
  266 |     /**
  267 |      * Apply a text filter.
  268 |      */
  269 |     public function withTextFilter(string $textFilter): self
  270 |     {
  271 |         $this->textFilter = $textFilter;
  272 | 
  273 |         return $this;
  274 |     }
  275 | 
  276 |     /**
  277 |      * Apply a primary filter.
  278 |      */
  279 |     public function withPrimaryFilter(string $primaryFilter): self
  280 |     {
  281 |         $this->primaryFilter = $primaryFilter;
  282 | 
  283 |         return $this;
  284 |     }
  285 | 
  286 |     /**
  287 |      * Apply a bool filter.
  288 |      */
  289 |     public function withBoolFilter(string $boolFilter): self
  290 |     {
  291 |         $this->boolFilterList[] = $boolFilter;
  292 | 
  293 |         return $this;
  294 |     }
  295 | 
  296 |     /**
  297 |      * Apply a list of bool filters.
  298 |      *
  299 |      * @param string[] $boolFilterList
  300 |      */
  301 |     public function withBoolFilterList(array $boolFilterList): self
  302 |     {
  303 |         $this->boolFilterList = array_merge($this->boolFilterList, $boolFilterList);
  304 | 
  305 |         return $this;
  306 |     }
  307 | 
  308 |     /**
  309 |      * Apply a Where Item.
  310 |      */
  311 |     public function withWhere(WhereItem $whereItem): self
  312 |     {
  313 |         $this->whereItemList[] = $whereItem;
  314 | 
  315 |         return $this;
  316 |     }
  317 | 
  318 |     /**
  319 |      * Apply a list of additional applier class names.
  320 |      *
  321 |      * @param class-string<Applier\AdditionalApplier>[] $additionalApplierClassNameList
  322 |      */
  323 |     public function withAdditionalApplierClassNameList(array $additionalApplierClassNameList): self
  324 |     {
  325 |         $this->additionalApplierClassNameList = array_merge(
  326 |             $this->additionalApplierClassNameList,
  327 |             $additionalApplierClassNameList
  328 |         );
  329 | 
  330 |         return $this;
  331 |     }
  332 | 
  333 |     /**
  334 |      * @throws BadRequest
  335 |      */
  336 |     private function applyPrimaryFilter(): void
  337 |     {
  338 |         assert($this->queryBuilder !== null);
  339 |         assert($this->primaryFilter !== null);
  340 | 
  341 |         $this->createPrimaryFilterApplier()
  342 |             ->apply(
  343 |                 $this->queryBuilder,
  344 |                 $this->primaryFilter
  345 |             );
  346 |     }
  347 | 
  348 |     /**
  349 |      * @throws BadRequest
  350 |      */
  351 |     private function applyBoolFilterList(): void
  352 |     {
  353 |         assert($this->queryBuilder !== null);
  354 | 
  355 |         $this->createBoolFilterListApplier()
  356 |             ->apply(
  357 |                 $this->queryBuilder,
  358 |                 $this->boolFilterList
  359 |             );
  360 |     }
  361 | 
  362 |     private function applyTextFilter(): void
  363 |     {
  364 |         assert($this->queryBuilder !== null);
  365 |         assert($this->textFilter !== null);
  366 | 
  367 |         $this->createTextFilterApplier()
  368 |             ->apply(
  369 |                 $this->queryBuilder,
  370 |                 $this->textFilter,
  371 |                 TextFilterParams::create()
  372 |             );
  373 |     }
  374 | 
  375 |     private function applyAccessControlFilter(): void
  376 |     {
  377 |         assert($this->queryBuilder !== null);
  378 | 
  379 |         $this->createAccessControlFilterApplier()
  380 |             ->apply(
  381 |                 $this->queryBuilder
  382 |             );
  383 |     }
  384 | 
  385 |     /**
  386 |      * @throws Forbidden
  387 |      * @throws BadRequest
  388 |      */
  389 |     private function applyDefaultOrder(): void
  390 |     {
  391 |         assert($this->queryBuilder !== null);
  392 | 
  393 |         $order = $this->searchParams?->getOrder();
  394 | 
  395 |         $params = OrderParams::fromAssoc([
  396 |             'forceDefault' => true,
  397 |             'order' => $order,
  398 |         ]);
  399 | 
  400 |         $this->createOrderApplier()
  401 |             ->apply(
  402 |                 $this->queryBuilder,
  403 |                 $params
  404 |             );
  405 |     }
  406 | 
  407 |     /**
  408 |      * @throws BadRequest
  409 |      * @throws Forbidden
  410 |      */
  411 |     private function applyWhereItemList(): void
  412 |     {
  413 |         foreach ($this->whereItemList as $whereItem) {
  414 |             $this->applyWhereItem($whereItem);
  415 |         }
  416 |     }
  417 | 
  418 |     /**
  419 |      * @throws BadRequest
  420 |      * @throws Forbidden
  421 |      */
  422 |     private function applyWhereItem(WhereItem $whereItem): void
  423 |     {
  424 |         assert($this->queryBuilder !== null);
  425 | 
  426 |         $params = WhereParams::fromAssoc([
  427 |             'applyPermissionCheck' => $this->applyWherePermissionCheck,
  428 |             'forbidComplexExpressions' => $this->applyComplexExpressionsForbidden,
  429 |         ]);
  430 | 
  431 |         $this->createWhereApplier()
  432 |             ->apply(
  433 |                 $this->queryBuilder,
  434 |                 $whereItem,
  435 |                 $params
  436 |             );
  437 |     }
  438 | 
  439 |     /**
  440 |      * @throws Forbidden
  441 |      * @throws BadRequest
  442 |      */
  443 |     private function applyFromSearchParams(): void
  444 |     {
  445 |         if (!$this->searchParams) {
  446 |             return;
  447 |         }
  448 | 
  449 |         assert($this->queryBuilder !== null);
  450 | 
  451 |         if (
  452 |             !$this->applyDefaultOrder &&
  453 |             ($this->searchParams->getOrderBy() || $this->searchParams->getOrder())
  454 |         ) {
  455 |             $params = OrderParams::fromAssoc([
  456 |                 //'forbidComplexExpressions' => $this->applyComplexExpressionsForbidden,
  457 |                 'orderBy' => $this->searchParams->getOrderBy(),
  458 |                 'order' => $this->searchParams->getOrder(),
  459 |             ]);
  460 | 
  461 |             $this->createOrderApplier()
  462 |                 ->apply(
  463 |                     $this->queryBuilder,
  464 |                     $params
  465 |                 );
  466 |         }
  467 | 
  468 |         if (!$this->searchParams->getOrderBy() && !$this->searchParams->getOrder()) {
  469 |             $this->withDefaultOrder();
  470 |         }
  471 | 
  472 |         if ($this->searchParams->getMaxSize() !== null || $this->searchParams->getOffset() !== null) {
  473 |             $this->createLimitApplier()
  474 |                 ->apply(
  475 |                     $this->queryBuilder,
  476 |                     $this->searchParams->getOffset(),
  477 |                     $this->searchParams->getMaxSize()
  478 |                 );
  479 |         }
  480 | 
  481 |         if ($this->searchParams->getSelect()) {
  482 |             $this->createSelectApplier()
  483 |                 ->apply(
  484 |                     $this->queryBuilder,
  485 |                     $this->searchParams
  486 |                 );
  487 |         }
  488 | 
  489 |         if ($this->searchParams->getWhere()) {
  490 |             $this->whereItemList[] = $this->searchParams->getWhere();
  491 |         }
  492 |     }
  493 | 
  494 |     private function applyAdditional(): void
  495 |     {
  496 |         assert($this->queryBuilder !== null);
  497 | 
  498 |         if (count($this->additionalApplierClassNameList) === 0) {
  499 |             return;
  500 |         }
  501 | 
  502 |         $searchParams = SearchParams::fromRaw([
  503 |             'boolFilterList' => $this->boolFilterList,
  504 |             'primaryFilter' => $this->primaryFilter,
  505 |             'textFilter' => $this->textFilter,
  506 |         ]);
  507 | 
  508 |         if ($this->searchParams) {
  509 |             $searchParams = SearchParams::merge($searchParams, $this->searchParams);
  510 |         }
  511 | 
  512 |         $this->createAdditionalApplier()->apply(
  513 |             $this->additionalApplierClassNameList,
  514 |             $this->queryBuilder,
  515 |             $searchParams
  516 |         );
  517 |     }
  518 | 
  519 |     private function createWhereApplier(): WhereApplier
  520 |     {
  521 |         assert($this->entityType !== null);
  522 | 
  523 |         return $this->applierFactory->createWhere($this->entityType, $this->user);
  524 |     }
  525 | 
  526 |     private function createSelectApplier(): SelectApplier
  527 |     {
  528 |         assert($this->entityType !== null);
  529 | 
  530 |         return $this->applierFactory->createSelect($this->entityType, $this->user);
  531 |     }
  532 | 
  533 |     private function createOrderApplier(): OrderApplier
  534 |     {
  535 |         assert($this->entityType !== null);
  536 | 
  537 |         return $this->applierFactory->createOrder($this->entityType, $this->user);
  538 |     }
  539 | 
  540 |     private function createLimitApplier(): LimitApplier
  541 |     {
  542 |         assert($this->entityType !== null);
  543 | 
  544 |         return $this->applierFactory->createLimit($this->entityType, $this->user);
  545 |     }
  546 | 
  547 |     private function createAccessControlFilterApplier(): AccessControlFilterApplier
  548 |     {
  549 |         assert($this->entityType !== null);
  550 | 
  551 |         return $this->applierFactory->createAccessControlFilter($this->entityType, $this->user);
  552 |     }
  553 | 
  554 |     private function createTextFilterApplier(): TextFilterApplier
  555 |     {
  556 |         assert($this->entityType !== null);
  557 | 
  558 |         return $this->applierFactory->createTextFilter($this->entityType, $this->user);
  559 |     }
  560 | 
  561 |     private function createPrimaryFilterApplier(): PrimaryFilterApplier
  562 |     {
  563 |         assert($this->entityType !== null);
  564 | 
  565 |         return $this->applierFactory->createPrimaryFilter($this->entityType, $this->user);
  566 |     }
  567 | 
  568 |     private function createBoolFilterListApplier(): BoolFilterListApplier
  569 |     {
  570 |         assert($this->entityType !== null);
  571 | 
  572 |         return $this->applierFactory->createBoolFilterList($this->entityType, $this->user);
  573 |     }
  574 | 
  575 |     private function createAdditionalApplier(): AdditionalApplier
  576 |     {
  577 |         assert($this->entityType !== null);
  578 | 
  579 |         return $this->applierFactory->createAdditional($this->entityType, $this->user);
  580 |     }
  581 | }
===== END FILE: application/Espo/Core/Select/SelectBuilder.php =====

===== FILE: application/Espo/Tools/GlobalSearch/Service.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Tools\GlobalSearch;
   31 | 
   32 | use Espo\Core\Acl;
   33 | use Espo\Core\Name\Field;
   34 | use Espo\Core\ORM\Type\FieldType;
   35 | use Espo\Core\Record\Collection;
   36 | use Espo\Core\Utils\Config;
   37 | use Espo\Core\Utils\Metadata;
   38 | use Espo\ORM\Entity;
   39 | use Espo\ORM\EntityCollection;
   40 | use Espo\ORM\EntityManager;
   41 | use Espo\ORM\Name\Attribute;
   42 | use Espo\ORM\Query\Select;
   43 | use Espo\ORM\Query\Part\Order;
   44 | use Espo\ORM\Query\Part\Expression as Expr;
   45 | 
   46 | use Espo\Core\Select\Text\FullTextSearch\DataComposerFactory as FullTextSearchDataComposerFactory;
   47 | use Espo\Core\Select\Text\FullTextSearch\DataComposer\Params as FullTextSearchDataComposerParams;
   48 | use Espo\Core\Select\SelectBuilderFactory;
   49 | 
   50 | class Service
   51 | {
   52 |     public function __construct(
   53 |         private FullTextSearchDataComposerFactory $fullTextSearchDataComposerFactory,
   54 |         private SelectBuilderFactory $selectBuilderFactory,
   55 |         private EntityManager $entityManager,
   56 |         private Metadata $metadata,
   57 |         private Acl $acl,
   58 |         private Config $config
   59 |     ) {}
   60 | 
   61 |     /**
   62 |      * @param string $filter A search query.
   63 |      * @param int $offset An offset.
   64 |      * @param ?int $maxSize A limit.
   65 |      * @return Collection<Entity>
   66 |      */
   67 |     public function find(string $filter, int $offset = 0, ?int $maxSize = null): Collection
   68 |     {
   69 |         $entityTypeList = $this->config->get('globalSearchEntityList') ?? [];
   70 |         $maxSize ??= (int) $this->config->get('recordsPerPage');
   71 | 
   72 |         $hasFullTextSearch = false;
   73 | 
   74 |         $queryList = [];
   75 | 
   76 |         foreach ($entityTypeList as $i => $entityType) {
   77 |             $query = $this->getEntityTypeQuery(
   78 |                 $entityType,
   79 |                 $i,
   80 |                 $filter,
   81 |                 $offset,
   82 |                 $maxSize,
   83 |                 $hasFullTextSearch
   84 |             );
   85 | 
   86 |             if (!$query) {
   87 |                 continue;
   88 |             }
   89 | 
   90 |             $queryList[] = $query;
   91 |         }
   92 | 
   93 |         if (count($queryList) === 0) {
   94 |             return new Collection(new EntityCollection(), 0);
   95 |         }
   96 | 
   97 |         $builder = $this->entityManager->getQueryBuilder()
   98 |             ->union()
   99 |             ->all()
  100 |             ->limit($offset, $maxSize + 1);
  101 | 
  102 |         foreach ($queryList as $query) {
  103 |             $builder->query($query);
  104 |         }
  105 | 
  106 |         if ($hasFullTextSearch) {
  107 |             $builder->order('relevance', 'DESC');
  108 |         }
  109 | 
  110 |         $builder->order('order', 'DESC');
  111 |         $builder->order(Field::NAME, 'ASC');
  112 | 
  113 |         $unionQuery = $builder->build();
  114 | 
  115 |         $collection = new EntityCollection();
  116 | 
  117 |         $sth = $this->entityManager->getQueryExecutor()->execute($unionQuery);
  118 | 
  119 |         while ($row = $sth->fetch()) {
  120 |             $entity = $this->entityManager
  121 |                 ->getRDBRepository($row['entityType'])
  122 |                 ->select([Attribute::ID, Field::NAME])
  123 |                 ->where([Attribute::ID => $row[Attribute::ID]])
  124 |                 ->findOne();
  125 | 
  126 |             if (!$entity) {
  127 |                 continue;
  128 |             }
  129 | 
  130 |             $collection->append($entity);
  131 |         }
  132 | 
  133 |         return Collection::createNoCount($collection, $maxSize);
  134 |     }
  135 | 
  136 |     protected function getEntityTypeQuery(
  137 |         string $entityType,
  138 |         int $i,
  139 |         string $filter,
  140 |         int $offset,
  141 |         int $maxSize,
  142 |         bool &$hasFullTextSearch
  143 |     ): ?Select {
  144 | 
  145 |         if (!$this->acl->checkScope($entityType, Acl\Table::ACTION_READ)) {
  146 |             return null;
  147 |         }
  148 | 
  149 |         if (!$this->metadata->get(['scopes', $entityType])) {
  150 |             return null;
  151 |         }
  152 | 
  153 |         $selectBuilder = $this->selectBuilderFactory
  154 |             ->create()
  155 |             ->from($entityType)
  156 |             ->withStrictAccessControl()
  157 |             ->withTextFilter($filter);
  158 | 
  159 |         $entityDefs = $this->entityManager->getDefs()->getEntity($entityType);
  160 | 
  161 |         $nameAttribute = $entityDefs->hasField('name') ?
  162 |             'name' : 'id';
  163 | 
  164 |         $selectList = [
  165 |             Attribute::ID,
  166 |             $nameAttribute,
  167 |             ['VALUE:' . $entityType, 'entityType'],
  168 |             [(string) $i, 'order'],
  169 |         ];
  170 | 
  171 |         $fullTextSearchDataComposer = $this->fullTextSearchDataComposerFactory->create($entityType);
  172 | 
  173 |         $fullTextSearchData = $fullTextSearchDataComposer->compose(
  174 |             $filter,
  175 |             FullTextSearchDataComposerParams::create()
  176 |         );
  177 | 
  178 |         $isPerson = $this->metadata
  179 |             ->get(['entityDefs', $entityType, 'fields', Field::NAME, 'type']) === FieldType::PERSON_NAME;
  180 | 
  181 |         if ($isPerson) {
  182 |             $selectList[] = 'firstName';
  183 |             $selectList[] = 'lastName';
  184 |         } else {
  185 |             $selectList[] = ['VALUE:', 'firstName'];
  186 |             $selectList[] = ['VALUE:', 'lastName'];
  187 |         }
  188 | 
  189 |         $query = $selectBuilder->build();
  190 | 
  191 |         $queryBuilder = $this->entityManager
  192 |             ->getQueryBuilder()
  193 |             ->select()
  194 |             ->clone($query)
  195 |             ->limit(0, $offset + $maxSize + 1)
  196 |             ->select($selectList)
  197 |             ->order([]);
  198 | 
  199 |         if ($fullTextSearchData) {
  200 |             $hasFullTextSearch = true;
  201 | 
  202 |             $expression = $fullTextSearchData->getExpression();
  203 | 
  204 |             $queryBuilder
  205 |                 ->select($expression, 'relevance')
  206 |                 ->order($expression, Order::DESC);
  207 |         } else {
  208 |             $queryBuilder->select(Expr::value(1.1), 'relevance');
  209 |         }
  210 | 
  211 |         $queryBuilder->order($nameAttribute);
  212 | 
  213 |         return $queryBuilder->build();
  214 |     }
  215 | }
===== END FILE: application/Espo/Tools/GlobalSearch/Service.php =====

===== FILE: application/Espo/Modules/Crm/Tools/MassEmail/UnsubscribeService.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Modules\Crm\Tools\MassEmail;
   31 | 
   32 | use Espo\Core\Exceptions\NotFound;
   33 | use Espo\Core\HookManager;
   34 | use Espo\Core\Name\Field;
   35 | use Espo\Core\ORM\EntityManager;
   36 | use Espo\Core\Utils\Hasher;
   37 | use Espo\Entities\EmailAddress;
   38 | use Espo\Modules\Crm\Entities\Campaign;
   39 | use Espo\Modules\Crm\Entities\CampaignLogRecord;
   40 | use Espo\Modules\Crm\Entities\EmailQueueItem;
   41 | use Espo\Modules\Crm\Entities\MassEmail;
   42 | use Espo\Modules\Crm\Entities\TargetList;
   43 | use Espo\Modules\Crm\Tools\Campaign\LogService;
   44 | use Espo\Modules\Crm\Tools\MassEmail\Util as MassEmailUtil;
   45 | use Espo\ORM\Collection;
   46 | use Espo\ORM\Entity;
   47 | use Espo\Repositories\EmailAddress as EmailAddressRepository;
   48 | 
   49 | class UnsubscribeService
   50 | {
   51 |     public function __construct(
   52 |         private EntityManager $entityManager,
   53 |         private HookManager $hookManager,
   54 |         private LogService $service,
   55 |         private MassEmailUtil $util,
   56 |         private Hasher $hasher,
   57 |     ) {}
   58 | 
   59 |     /**
   60 |      * @throws NotFound
   61 |      */
   62 |     public function unsubscribe(string $queueItemId): void
   63 |     {
   64 |         [$queueItem, $campaign, $massEmail, $target] = $this->getRecords($queueItemId);
   65 | 
   66 |         if ($massEmail->optOutEntirely()) {
   67 |             $emailAddress = $target->get('emailAddress');
   68 | 
   69 |             if ($emailAddress) {
   70 |                 $address = $this->getEmailAddressRepository()->getByAddress($emailAddress);
   71 | 
   72 |                 if ($address) {
   73 |                     $address->setOptedOut(true);
   74 |                     $this->entityManager->saveEntity($address);
   75 |                 }
   76 |             }
   77 |         }
   78 | 
   79 |         $link = $this->util->getLinkByEntityType($target->getEntityType());
   80 | 
   81 |         /** @var Collection<TargetList> $targetListList */
   82 |         $targetListList = $this->entityManager
   83 |             ->getRDBRepository(MassEmail::ENTITY_TYPE)
   84 |             ->getRelation($massEmail, 'targetLists')
   85 |             ->find();
   86 | 
   87 |         foreach ($targetListList as $targetList) {
   88 |             $relation = $this->entityManager
   89 |                 ->getRDBRepository(TargetList::ENTITY_TYPE)
   90 |                 ->getRelation($targetList, $link);
   91 | 
   92 |             if ($relation->getColumn($target, 'optedOut')) {
   93 |                 continue;
   94 |             }
   95 | 
   96 |             $relation->updateColumnsById($target->getId(), ['optedOut' => true]);
   97 | 
   98 |             $hookData = [
   99 |                 'link' => $link,
  100 |                 'targetId' => $target->getId(),
  101 |                 'targetType' => $target->getEntityType(),
  102 |             ];
  103 | 
  104 |             $this->hookManager->process(
  105 |                 TargetList::ENTITY_TYPE,
  106 |                 'afterOptOut',
  107 |                 $targetList,
  108 |                 [],
  109 |                 $hookData
  110 |             );
  111 |         }
  112 | 
  113 |         $this->hookManager->process($target->getEntityType(), 'afterOptOut', $target);
  114 | 
  115 |         if ($campaign) {
  116 |             $this->service->logOptedOut($campaign->getId(), $queueItem, $target);
  117 |         }
  118 |     }
  119 | 
  120 |     /**
  121 |      * @throws NotFound
  122 |      */
  123 |     public function subscribeAgain(string $queueItemId): void
  124 |     {
  125 |         [, $campaign, $massEmail, $target] = $this->getRecords($queueItemId);
  126 | 
  127 |         if ($massEmail->optOutEntirely()) {
  128 |             $emailAddress = $target->get('emailAddress');
  129 | 
  130 |             if ($emailAddress) {
  131 |                 $ea = $this->getEmailAddressRepository()->getByAddress($emailAddress);
  132 | 
  133 |                 if ($ea) {
  134 |                     $ea->setOptedOut(false);
  135 |                     $this->entityManager->saveEntity($ea);
  136 |                 }
  137 |             }
  138 |         }
  139 | 
  140 |         $link = $this->util->getLinkByEntityType($target->getEntityType());
  141 | 
  142 |         /** @var Collection<TargetList> $targetListList */
  143 |         $targetListList = $this->entityManager
  144 |             ->getRDBRepository(MassEmail::ENTITY_TYPE)
  145 |             ->getRelation($massEmail, 'targetLists')
  146 |             ->find();
  147 | 
  148 |         foreach ($targetListList as $targetList) {
  149 |             $relation = $this->entityManager
  150 |                 ->getRDBRepository(TargetList::ENTITY_TYPE)
  151 |                 ->getRelation($targetList, $link);
  152 | 
  153 |             if (!$relation->getColumn($target, 'optedOut')) {
  154 |                 continue;
  155 |             }
  156 | 
  157 |             $relation->updateColumnsById($target->getId(), ['optedOut' => false]);
  158 | 
  159 |             $hookData = [
  160 |                 'link' => $link,
  161 |                 'targetId' => $target->getId(),
  162 |                 'targetType' => $target->getEntityType(),
  163 |             ];
  164 | 
  165 |             $this->hookManager
  166 |                 ->process(TargetList::ENTITY_TYPE, 'afterCancelOptOut', $targetList, [], $hookData);
  167 |         }
  168 | 
  169 |         $this->hookManager->process($target->getEntityType(), 'afterCancelOptOut', $target);
  170 | 
  171 |         if ($campaign) {
  172 |             $logRecord = $this->entityManager
  173 |                 ->getRDBRepository(CampaignLogRecord::ENTITY_TYPE)
  174 |                 ->where([
  175 |                     'queueItemId' => $queueItemId,
  176 |                     'action' => CampaignLogRecord::ACTION_OPTED_OUT,
  177 |                 ])
  178 |                 ->order(Field::CREATED_AT, true)
  179 |                 ->findOne();
  180 | 
  181 |             if ($logRecord) {
  182 |                 $this->entityManager->removeEntity($logRecord);
  183 |             }
  184 |         }
  185 |     }
  186 | 
  187 | 
  188 |     /**
  189 |      * @throws NotFound
  190 |      */
  191 |     public function unsubscribeWithHash(string $emailAddress, string $hash): void
  192 |     {
  193 |         $address = $this->getEmailAddressWithHash($emailAddress, $hash);
  194 | 
  195 |         if ($address->isOptedOut()) {
  196 |             return;
  197 |         }
  198 | 
  199 |         $address->setOptedOut(true);
  200 |         $this->entityManager->saveEntity($address);
  201 | 
  202 |         $entityList = $this->getEmailAddressRepository()->getEntityListByAddressId($address->getId());
  203 | 
  204 |         foreach ($entityList as $entity) {
  205 |             $this->hookManager->process($entity->getEntityType(), 'afterOptOut', $entity);
  206 |         }
  207 |     }
  208 | 
  209 |     /**
  210 |      * @throws NotFound
  211 |      */
  212 |     public function subscribeAgainWithHash(string $emailAddress, string $hash): void
  213 |     {
  214 |         $address = $this->getEmailAddressWithHash($emailAddress, $hash);
  215 | 
  216 |         if (!$address->isOptedOut()) {
  217 |             return;
  218 |         }
  219 | 
  220 |         $entityList = $this->getEmailAddressRepository()->getEntityListByAddressId($address->getId());
  221 | 
  222 |         $address->setOptedOut(false);
  223 |         $this->entityManager->saveEntity($address);
  224 | 
  225 |         foreach ($entityList as $entity) {
  226 |             $this->hookManager->process($entity->getEntityType(), 'afterCancelOptOut', $entity);
  227 |         }
  228 |     }
  229 | 
  230 |     /**
  231 |      * @throws NotFound
  232 |      */
  233 |     public function isSubscribed(string $queueItemId): bool
  234 |     {
  235 |         [,, $massEmail, $target] = $this->getRecords($queueItemId);
  236 | 
  237 |         if ($massEmail->optOutEntirely()) {
  238 |             $emailAddress = $target->get('emailAddress');
  239 | 
  240 |             if ($emailAddress) {
  241 |                 $address = $this->getEmailAddressRepository()->getByAddress($emailAddress);
  242 | 
  243 |                 if ($address && !$address->isOptedOut()) {
  244 |                     return true;
  245 |                 }
  246 |             }
  247 |         }
  248 | 
  249 |         $link = $this->util->getLinkByEntityType($target->getEntityType());
  250 | 
  251 |         /** @var Collection<TargetList> $targetListList */
  252 |         $targetListList = $this->entityManager
  253 |             ->getRDBRepository(MassEmail::ENTITY_TYPE)
  254 |             ->getRelation($massEmail, 'targetLists')
  255 |             ->find();
  256 | 
  257 |         foreach ($targetListList as $targetList) {
  258 |             $relation = $this->entityManager
  259 |                 ->getRDBRepository(TargetList::ENTITY_TYPE)
  260 |                 ->getRelation($targetList, $link);
  261 | 
  262 |             if (!$relation->getColumn($target, 'optedOut')) {
  263 |                 return true;
  264 |             }
  265 |         }
  266 | 
  267 |         return false;
  268 |     }
  269 | 
  270 |     /**
  271 |      * @throws NotFound
  272 |      */
  273 |     public function isSubscribedWithHash(string $emailAddress, string $hash): bool
  274 |     {
  275 |         $address = $this->getEmailAddressWithHash($emailAddress, $hash);
  276 | 
  277 |         return !$address->isOptedOut();
  278 |     }
  279 | 
  280 |     private function getEmailAddressRepository(): EmailAddressRepository
  281 |     {
  282 |         /** @var EmailAddressRepository */
  283 |         return $this->entityManager->getRepository(EmailAddress::ENTITY_TYPE);
  284 |     }
  285 | 
  286 |     /**
  287 |      * @return array{EmailQueueItem, ?Campaign, MassEmail, Entity}
  288 |      * @throws NotFound
  289 |      */
  290 |     private function getRecords(string $queueItemId): array
  291 |     {
  292 |         /** @var ?EmailQueueItem $queueItem */
  293 |         $queueItem = $this->entityManager->getEntityById(EmailQueueItem::ENTITY_TYPE, $queueItemId);
  294 | 
  295 |         if (!$queueItem) {
  296 |             throw new NotFound("No item.");
  297 |         }
  298 | 
  299 |         $massEmail = $queueItem->getMassEmail();
  300 | 
  301 |         if (!$massEmail) {
  302 |             throw new NotFound("Mass Email not found or not set.");
  303 |         }
  304 | 
  305 |         $campaign = $massEmail->getCampaign();
  306 | 
  307 |         $targetType = $queueItem->getTargetType();
  308 |         $targetId = $queueItem->getTargetId();
  309 | 
  310 |         $target = $this->entityManager->getEntityById($targetType, $targetId);
  311 | 
  312 |         if (!$target) {
  313 |             throw new NotFound();
  314 |         }
  315 | 
  316 |         return [$queueItem, $campaign, $massEmail, $target];
  317 |     }
  318 | 
  319 |     /**
  320 |      * @throws NotFound
  321 |      */
  322 |     private function getEmailAddressWithHash(string $emailAddress, string $hash): EmailAddress
  323 |     {
  324 |         $hash2 = $this->hasher->hash($emailAddress);
  325 | 
  326 |         if ($hash2 !== $hash) {
  327 |             throw new NotFound();
  328 |         }
  329 | 
  330 |         $address = $this->getEmailAddressRepository()->getByAddress($emailAddress);
  331 | 
  332 |         if (!$address) {
  333 |             throw new NotFound();
  334 |         }
  335 | 
  336 |         return $address;
  337 |     }
  338 | }
===== END FILE: application/Espo/Modules/Crm/Tools/MassEmail/UnsubscribeService.php =====

===== FILE: application/Espo/Core/Utils/ClientManager.php =====
    1 | <?php
    2 | /************************************************************************
    3 |  * This file is part of EspoCRM.
    4 |  *
    5 |  * EspoCRM – Open Source CRM application.
    6 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    7 |  * Website: https://www.espocrm.com
    8 |  *
    9 |  * This program is free software: you can redistribute it and/or modify
   10 |  * it under the terms of the GNU Affero General Public License as published by
   11 |  * the Free Software Foundation, either version 3 of the License, or
   12 |  * (at your option) any later version.
   13 |  *
   14 |  * This program is distributed in the hope that it will be useful,
   15 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   16 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   17 |  * GNU Affero General Public License for more details.
   18 |  *
   19 |  * You should have received a copy of the GNU Affero General Public License
   20 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   21 |  *
   22 |  * The interactive user interfaces in modified source and object code versions
   23 |  * of this program must display Appropriate Legal Notices, as required under
   24 |  * Section 5 of the GNU Affero General Public License version 3.
   25 |  *
   26 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   27 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   28 |  ************************************************************************/
   29 | 
   30 | namespace Espo\Core\Utils;
   31 | 
   32 | use Espo\Core\Api\Response;
   33 | use Espo\Core\Api\ResponseWrapper;
   34 | use Espo\Core\Utils\Client\DevModeJsFileListProvider;
   35 | use Espo\Core\Utils\Client\LoaderParamsProvider;
   36 | use Espo\Core\Utils\Client\RenderParams;
   37 | use Espo\Core\Utils\Client\Script;
   38 | use Espo\Core\Utils\Client\SecurityParams;
   39 | use Espo\Core\Utils\File\Manager as FileManager;
   40 | 
   41 | use Slim\Psr7\Response as Psr7Response;
   42 | use Slim\ResponseEmitter;
   43 | 
   44 | /**
   45 |  * Renders the main HTML page.
   46 |  */
   47 | class ClientManager
   48 | {
   49 |     private string $mainHtmlFilePath = 'html/main.html';
   50 |     private string $runScript = 'app.start();';
   51 |     private string $faviconAlternate = 'client/img/favicon.ico';
   52 |     private string $favicon = 'client/img/favicon.svg';
   53 |     private string $basePath = '';
   54 |     private string $apiUrl = 'api/v1';
   55 |     private string $applicationId = 'espocrm';
   56 | 
   57 |     private string $nonce;
   58 | 
   59 |     private const APP_DESCRIPTION = "EspoCRM – Open Source CRM application.";
   60 | 
   61 |     public function __construct(
   62 |         private Config $config,
   63 |         private ThemeManager $themeManager,
   64 |         private Metadata $metadata,
   65 |         private FileManager $fileManager,
   66 |         private DevModeJsFileListProvider $devModeJsFileListProvider,
   67 |         private Module $module,
   68 |         private LoaderParamsProvider $loaderParamsProvider,
   69 |     ) {
   70 |         $this->nonce = Util::generateKey();
   71 |     }
   72 | 
   73 |     public function setBasePath(string $basePath): void
   74 |     {
   75 |         $this->basePath = $basePath;
   76 |     }
   77 | 
   78 |     public function getBasePath(): string
   79 |     {
   80 |         return $this->basePath;
   81 |     }
   82 | 
   83 |     /**
   84 |      * @todo Move to a separate class.
   85 |      */
   86 |     public function writeHeaders(Response $response, ?SecurityParams $params = null): void
   87 |     {
   88 |         if ($this->config->get('clientSecurityHeadersDisabled')) {
   89 |             return;
   90 |         }
   91 | 
   92 |         $params ??= new SecurityParams();
   93 | 
   94 |         $response->setHeader('X-Content-Type-Options', 'nosniff');
   95 | 
   96 |         $this->writeContentSecurityPolicyHeader($response, $params);
   97 |         $this->writeStrictTransportSecurityHeader($response);
   98 |     }
   99 | 
  100 |     private function writeContentSecurityPolicyHeader(Response $response, SecurityParams $params): void
  101 |     {
  102 |         if ($this->config->get('clientCspDisabled')) {
  103 |             return;
  104 |         }
  105 | 
  106 |         $string = "script-src 'self' 'nonce-$this->nonce' 'unsafe-eval'";
  107 | 
  108 |         /** @var string[] $scriptSourceList */
  109 |         $scriptSourceList = $this->config->get('clientCspScriptSourceList') ?? [];
  110 | 
  111 |         foreach ($scriptSourceList as $src) {
  112 |             $string .= ' ' . $src;
  113 |         }
  114 | 
  115 |         // Checking the parameter for bc.
  116 |         if (!$this->config->get('clientXFrameOptionsHeaderDisabled')) {
  117 |             $string .= '; frame-ancestors';
  118 | 
  119 |             foreach (["'self'", ...$params->frameAncestors] as $item) {
  120 |                 $string .= ' ' . $item;
  121 |             }
  122 |         }
  123 | 
  124 |         $response->setHeader('Content-Security-Policy', $string);
  125 |     }
  126 | 
  127 |     private function writeStrictTransportSecurityHeader(Response $response): void
  128 |     {
  129 |         if ($this->config->get('clientStrictTransportSecurityHeaderDisabled')) {
  130 |             return;
  131 |         }
  132 | 
  133 |         $siteUrl = $this->config->get('siteUrl') ?? '';
  134 | 
  135 |         if (str_starts_with($siteUrl, 'https://')) {
  136 |             $response->setHeader('Strict-Transport-Security', 'max-age=10368000');
  137 |         }
  138 |     }
  139 | 
  140 |     /**
  141 |      * @param array<string, mixed> $vars
  142 |      */
  143 |     public function display(?string $runScript = null, ?string $htmlFilePath = null, array $vars = []): void
  144 |     {
  145 |         $body = $this->renderInternal($runScript, $htmlFilePath, $vars);
  146 | 
  147 |         $response = new ResponseWrapper(new Psr7Response());
  148 | 
  149 |         $this->writeHeaders($response);
  150 |         $response->writeBody($body);
  151 | 
  152 |         (new ResponseEmitter())->emit($response->toPsr7());
  153 |     }
  154 | 
  155 |     /**
  156 |      * Render.
  157 |      *
  158 |      * @param RenderParams $params Parameters.
  159 |      * @return string A result HTML.
  160 |      */
  161 |     public function render(RenderParams $params): string
  162 |     {
  163 |         return $this->renderInternal(
  164 |             $params->runScript,
  165 |             null,
  166 |             [],
  167 |             $params->scripts
  168 |         );
  169 |     }
  170 | 
  171 |     /**
  172 |      * @param array<string, mixed> $vars
  173 |      * @param Script[] $additionalScripts
  174 |      */
  175 |     private function renderInternal(
  176 |         ?string $runScript = null,
  177 |         ?string $htmlFilePath = null,
  178 |         array $vars = [],
  179 |         array $additionalScripts = []
  180 |     ): string {
  181 | 
  182 |         $runScript ??= $this->runScript;
  183 |         $htmlFilePath ??= $this->mainHtmlFilePath;
  184 | 
  185 |         $cacheTimestamp = $this->getCacheTimestamp();
  186 |         $jsFileList = $this->getJsFileList();
  187 |         $appTimestamp = $this->getAppTimestamp();
  188 | 
  189 |         if ($this->isDeveloperMode()) {
  190 |             $useCache = $this->useCacheInDeveloperMode();
  191 |             $loaderCacheTimestamp = null;
  192 |         } else {
  193 |             $useCache = $this->useCache();
  194 |             $loaderCacheTimestamp = $appTimestamp;
  195 |         }
  196 | 
  197 |         $cssFileList = $this->metadata->get(['app', 'client', 'cssList'], []);
  198 |         $linkList = $this->metadata->get(['app', 'client', 'linkList'], []);
  199 |         $faviconAlternate = $this->metadata->get('app.client.faviconAlternate') ?? $this->faviconAlternate;
  200 |         [$favicon, $faviconType] = $this->getFaviconData();
  201 | 
  202 |         $scriptsHtml = implode('',
  203 |             array_map(fn ($file) => $this->getScriptItemHtml($file, $appTimestamp), $jsFileList)
  204 |         );
  205 | 
  206 |         foreach ($additionalScripts as $it) {
  207 |             $scriptsHtml .= $this->getScriptItemHtml(
  208 |                 file: null,
  209 |                 appTimestamp: $appTimestamp,
  210 |                 withNonce: true,
  211 |                 cache: $it->cacheBusting,
  212 |                 source: $it->source,
  213 |                 async: $it->async,
  214 |                 defer: $it->defer,
  215 |             );
  216 |         }
  217 | 
  218 |         $additionalStyleSheetsHtml = implode('',
  219 |             array_map(fn ($file) => $this->getCssItemHtml($file, $appTimestamp), $cssFileList)
  220 |         );
  221 | 
  222 |         $linksHtml = implode('',
  223 |             array_map(fn ($item) => $this->getLinkItemHtml($item, $appTimestamp), $linkList)
  224 |         );
  225 | 
  226 |         $internalModuleList = array_map(
  227 |             fn ($moduleName) => Util::fromCamelCase($moduleName, '-'),
  228 |             $this->module->getInternalList()
  229 |         );
  230 | 
  231 |         $data = [
  232 |             'applicationId' => $this->applicationId,
  233 |             'apiUrl' => $this->apiUrl,
  234 |             'applicationName' => $this->config->get('applicationName', 'EspoCRM'),
  235 |             'cacheTimestamp' => $cacheTimestamp,
  236 |             'appTimestamp' => $appTimestamp,
  237 |             'loaderCacheTimestamp' => Json::encode($loaderCacheTimestamp),
  238 |             'stylesheet' => $this->themeManager->getStylesheet(),
  239 |             'runScript' => $runScript,
  240 |             'basePath' => $this->basePath,
  241 |             'useCache' => $useCache ? 'true' : 'false',
  242 |             'appClientClassName' => 'app',
  243 |             'scriptsHtml' => $scriptsHtml,
  244 |             'additionalStyleSheetsHtml' => $additionalStyleSheetsHtml,
  245 |             'linksHtml' => $linksHtml,
  246 |             'faviconAlternate' => $faviconAlternate,
  247 |             'favicon' => $favicon,
  248 |             'faviconType' => $faviconType,
  249 |             'ajaxTimeout' => $this->config->get('ajaxTimeout') ?? 60000,
  250 |             'internalModuleList' => Json::encode($internalModuleList),
  251 |             'bundledModuleList' => Json::encode($this->getBundledModuleList()),
  252 |             'applicationDescription' => $this->config->get('applicationDescription') ?? self::APP_DESCRIPTION,
  253 |             'nonce' => $this->nonce,
  254 |             'loaderParams' => Json::encode([
  255 |                 'basePath' => $this->basePath,
  256 |                 'cacheTimestamp' => $loaderCacheTimestamp,
  257 |                 'internalModuleList' => $internalModuleList,
  258 |                 'transpiledModuleList' => $this->getTranspiledModuleList(),
  259 |                 'libsConfig' => $this->loaderParamsProvider->getLibsConfig(),
  260 |                 'aliasMap' => $this->loaderParamsProvider->getAliasMap(),
  261 |             ]),
  262 |         ];
  263 | 
  264 |         $html = $this->fileManager->getContents($htmlFilePath);
  265 | 
  266 |         foreach ($vars as $key => $value) {
  267 |             $html = str_replace('{{' . $key . '}}', $value, $html);
  268 |         }
  269 | 
  270 |         foreach ($data as $key => $value) {
  271 |             if (array_key_exists($key, $vars)) {
  272 |                 continue;
  273 |             }
  274 | 
  275 |             $html = str_replace('{{' . $key . '}}', $value, $html);
  276 |         }
  277 | 
  278 |         return $html;
  279 |     }
  280 | 
  281 |     /**
  282 |      * @return string[]
  283 |      */
  284 |     private function getJsFileList(): array
  285 |     {
  286 |         if ($this->isDeveloperMode()) {
  287 |             return array_merge(
  288 |                 $this->metadata->get(['app', 'client', 'developerModeScriptList']) ?? [],
  289 |                 $this->getDeveloperModeBundleLibFileList(),
  290 |             );
  291 |         }
  292 | 
  293 |         return $this->metadata->get(['app', 'client', 'scriptList']) ?? [];
  294 |     }
  295 | 
  296 |     /**
  297 |      * @return string[]
  298 |      */
  299 |     private function getDeveloperModeBundleLibFileList(): array
  300 |     {
  301 |         return $this->devModeJsFileListProvider->get();
  302 |     }
  303 | 
  304 |     private function isDeveloperMode(): bool
  305 |     {
  306 |         return (bool) $this->config->get('isDeveloperMode');
  307 |     }
  308 | 
  309 |     private function useCache(): bool
  310 |     {
  311 |         return (bool) $this->config->get('useCache');
  312 |     }
  313 | 
  314 |     private function useCacheInDeveloperMode(): bool
  315 |     {
  316 |         return (bool) $this->config->get('useCacheInDeveloperMode');
  317 |     }
  318 | 
  319 |     private function getCacheTimestamp(): int
  320 |     {
  321 |         if (!$this->useCache()) {
  322 |             return time();
  323 |         }
  324 | 
  325 |         return $this->config->get('cacheTimestamp', 0);
  326 |     }
  327 | 
  328 |     private function getAppTimestamp(): int
  329 |     {
  330 |         if (!$this->useCache()) {
  331 |             return time();
  332 |         }
  333 | 
  334 |         return $this->config->get('appTimestamp', 0);
  335 |     }
  336 | 
  337 |     private function getScriptItemHtml(
  338 |         ?string $file,
  339 |         int $appTimestamp,
  340 |         bool $withNonce = false,
  341 |         bool $cache = true,
  342 |         ?string $source = null,
  343 |         bool $async = false,
  344 |         bool $defer = false,
  345 |     ): string {
  346 | 
  347 |         $src = $source ?? $this->basePath . $file;
  348 | 
  349 |         if ($cache) {
  350 |             $src .= '?r=' . $appTimestamp;
  351 |         }
  352 | 
  353 |         $noncePart = '';
  354 | 
  355 |         if ($withNonce) {
  356 |             $noncePart = " nonce=\"$this->nonce\"";
  357 |         }
  358 | 
  359 |         $paramsPart = '';
  360 | 
  361 |         if ($async) {
  362 |             $paramsPart .= ' async';
  363 |         }
  364 | 
  365 |         if ($defer) {
  366 |             $paramsPart .= ' defer';
  367 |         }
  368 | 
  369 |         return $this->getTabHtml() .
  370 |             "<script src=\"$src\" data-base-path=\"$this->basePath\"$noncePart$paramsPart></script>";
  371 |     }
  372 | 
  373 |     private function getCssItemHtml(string $file, int $appTimestamp): string
  374 |     {
  375 |         $src = $this->basePath . $file . '?r=' . $appTimestamp;
  376 | 
  377 |         return $this->getTabHtml() . "<link rel=\"stylesheet\" href=\"$src\">";
  378 |     }
  379 | 
  380 |     /**
  381 |      * @param array{
  382 |      *     href: string,
  383 |      *     noTimestamp?: bool,
  384 |      *     as?: string,
  385 |      *     rel?: string,
  386 |      *     type?: string,
  387 |      *     crossorigin?: bool,
  388 |      * } $item
  389 |      */
  390 |     private function getLinkItemHtml(array $item, int $appTimestamp): string
  391 |     {
  392 |         $href = $this->basePath . $item['href'];
  393 | 
  394 |         if (empty($item['noTimestamp'])) {
  395 |             $href .= '?r=' . $appTimestamp;
  396 |         }
  397 | 
  398 |         $as = $item['as'] ?? '';
  399 |         $rel = $item['rel'] ?? '';
  400 |         $type = $item['type'] ?? '';
  401 |         $part = '';
  402 | 
  403 |         if ($item['crossorigin'] ?? false) {
  404 |             $part .= ' crossorigin';
  405 |         }
  406 | 
  407 |         return $this->getTabHtml() .
  408 |             "<link rel=\"$rel\" href=\"$href\" as=\"$as\" as=\"$type\"$part>";
  409 |     }
  410 | 
  411 |     private function getTabHtml(): string
  412 |     {
  413 |         return "\n        ";
  414 |     }
  415 | 
  416 |     /**
  417 |      * @return string[]
  418 |      */
  419 |     private function getTranspiledModuleList(): array
  420 |     {
  421 |         $modules = array_values(array_filter(
  422 |             $this->module->getList(),
  423 |             fn ($item) => $this->module->get([$item, 'jsTranspiled'])
  424 |         ));
  425 | 
  426 |         return array_map(
  427 |             fn ($item) => Util::fromCamelCase($item, '-'),
  428 |             $modules
  429 |         );
  430 |     }
  431 | 
  432 |     /**
  433 |      * @return string[]
  434 |      */
  435 |     private function getBundledModuleList(): array
  436 |     {
  437 |         $modules = array_values(array_filter(
  438 |             $this->module->getList(),
  439 |             fn ($item) => $this->module->get([$item, 'bundled'])
  440 |         ));
  441 | 
  442 |         return array_map(
  443 |             fn ($item) => Util::fromCamelCase($item, '-'),
  444 |             $modules
  445 |         );
  446 |     }
  447 | 
  448 |     /**
  449 |      * @since 8.0.0
  450 |      */
  451 |     public function setApiUrl(string $apiUrl): void
  452 |     {
  453 |         $this->apiUrl = $apiUrl;
  454 |     }
  455 | 
  456 |     public function setApplicationId(string $applicationId): void
  457 |     {
  458 |         $this->applicationId = $applicationId;
  459 |     }
  460 | 
  461 |     /**
  462 |      * @return array{string, string}
  463 |      */
  464 |     private function getFaviconData(): array
  465 |     {
  466 |         $faviconSvgPath = $this->metadata->get('app.client.favicon') ?? $this->favicon;
  467 |         $faviconType = str_ends_with($faviconSvgPath, '.svg') ? 'image/svg+xml' : 'image/png';
  468 | 
  469 |         return [$faviconSvgPath, $faviconType];
  470 |     }
  471 | }
===== END FILE: application/Espo/Core/Utils/ClientManager.php =====

===== FILE: html/main.html =====
    1 | <!doctype html>
    2 | <html>
    3 |     <head>
    4 |         <title>{{applicationName}}</title>
    5 |         <script type="application/json" data-name="loader-params">{{loaderParams}}</script>{{scriptsHtml}}
    6 |         <link rel="stylesheet" href="{{basePath}}{{stylesheet}}?r={{cacheTimestamp}}" id='main-stylesheet'>{{additionalStyleSheetsHtml}}{{linksHtml}}
    7 |         <meta content="text/html;charset=utf-8" http-equiv="Content-Type">
    8 |         <meta content="utf-8" http-equiv="encoding">
    9 |         <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
   10 |         <meta name="description" content="{{applicationDescription}}">
   11 |         <meta name="mobile-web-app-capable" content="yes">
   12 |         <meta name="apple-mobile-web-app-capable" content="yes">
   13 |         <link rel="alternate icon" href="{{basePath}}{{faviconAlternate}}" type="image/x-icon">
   14 |         <link rel="icon" href="{{basePath}}{{favicon}}" type="{{faviconType}}">
   15 |         <script nonce="{{nonce}}">
   16 |             window.addEventListener('DOMContentLoaded', () => {
   17 |                 require('{{appClientClassName}}', App => {
   18 |                     new App({
   19 |                         id: '{{applicationId}}',
   20 |                         useCache: {{useCache}},
   21 |                         cacheTimestamp: {{cacheTimestamp}},
   22 |                         appTimestamp: {{appTimestamp}},
   23 |                         basePath: '{{basePath}}',
   24 |                         apiUrl: '{{apiUrl}}',
   25 |                         ajaxTimeout: {{ajaxTimeout}},
   26 |                         internalModuleList: {{internalModuleList}},
   27 |                         bundledModuleList: {{bundledModuleList}},
   28 |                     }, app => {
   29 |                         {{runScript}}
   30 |                     });
   31 |                 });
   32 |             });
   33 |         </script>
   34 |     </head>
   35 |     <body data-id="{{applicationId}}">
   36 |         <div class="container content"></div>
   37 |         <footer>
   38 |             <p class="credit small">&copy; 2025
   39 |             <a href="https://www.espocrm.com" title="Powered by EspoCRM" rel="noopener" target="_blank">EspoCRM</a></p>
   40 |         </footer>
   41 |     </body>
   42 | </html>
===== END FILE: html/main.html =====

===== FILE: client/src/controllers/admin.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | import Controller from 'controller';
   30 | import SearchManager from 'search-manager';
   31 | import SettingsEditView from 'views/settings/edit';
   32 | import AdminIndexView from 'views/admin/index';
   33 | 
   34 | class AdminController extends Controller {
   35 | 
   36 |     checkAccessGlobal() {
   37 |         if (this.getUser().isAdmin()) {
   38 |             return true;
   39 |         }
   40 | 
   41 |         return false;
   42 |     }
   43 | 
   44 |     // noinspection JSUnusedGlobalSymbols
   45 |     actionPage(options) {
   46 |         const page = options.page;
   47 | 
   48 |         if (options.options) {
   49 |             options = {
   50 |                 ...Espo.Utils.parseUrlOptionsParam(options.options),
   51 |                 ...options,
   52 |             };
   53 | 
   54 |             delete options.options;
   55 |         }
   56 | 
   57 |         if (!page) {
   58 |             throw new Error();
   59 |         }
   60 | 
   61 |         const methodName = 'action' + Espo.Utils.upperCaseFirst(page);
   62 | 
   63 |         if (this[methodName]) {
   64 |             this[methodName](options);
   65 | 
   66 |             return;
   67 |         }
   68 | 
   69 |         const defs = this.getPageDefs(page);
   70 | 
   71 |         if (!defs) {
   72 |             throw new Espo.Exceptions.NotFound();
   73 |         }
   74 | 
   75 |         if (defs.view) {
   76 |             this.main(defs.view, options);
   77 | 
   78 |             return;
   79 |         }
   80 | 
   81 |         if (!defs.recordView) {
   82 |             throw new Espo.Exceptions.NotFound();
   83 |         }
   84 | 
   85 |         const model = this.getSettingsModel();
   86 | 
   87 |         model.fetch().then(() => {
   88 |             model.id = '1';
   89 | 
   90 |             const editView = new SettingsEditView({
   91 |                 model: model,
   92 |                 headerTemplate: 'admin/settings/headers/page',
   93 |                 recordView: defs.recordView,
   94 |                 page: page,
   95 |                 label: defs.label,
   96 |                 optionsToPass: [
   97 |                     'page',
   98 |                     'label',
   99 |                 ],
  100 |             });
  101 | 
  102 |             this.main(editView);
  103 |         });
  104 |     }
  105 | 
  106 |     // noinspection JSUnusedGlobalSymbols
  107 |     actionIndex(options) {
  108 |         let isReturn = options.isReturn;
  109 |         const key = 'index';
  110 | 
  111 |         if (this.getRouter().backProcessed) {
  112 |             isReturn = true;
  113 |         }
  114 | 
  115 |         if (!isReturn && this.getStoredMainView(key)) {
  116 |             this.clearStoredMainView(key);
  117 |         }
  118 | 
  119 |         const view = new AdminIndexView();
  120 | 
  121 |         this.main(view, null, view => {
  122 |             view.render();
  123 | 
  124 |             this.listenTo(view, 'clear-cache', this.clearCache);
  125 |             this.listenTo(view, 'rebuild', this.rebuild);
  126 |         }, {
  127 |             useStored: isReturn,
  128 |             key: key,
  129 |         });
  130 |     }
  131 | 
  132 |     // noinspection JSUnusedGlobalSymbols
  133 |     actionUsers() {
  134 |         this.getRouter().dispatch('User', 'list', {fromAdmin: true});
  135 |     }
  136 | 
  137 |     // noinspection JSUnusedGlobalSymbols
  138 |     actionPortalUsers() {
  139 |         this.getRouter().dispatch('PortalUser', 'list', {fromAdmin: true});
  140 |     }
  141 | 
  142 |     // noinspection JSUnusedGlobalSymbols
  143 |     actionApiUsers() {
  144 |         this.getRouter().dispatch('ApiUser', 'list', {fromAdmin: true});
  145 |     }
  146 | 
  147 |     // noinspection JSUnusedGlobalSymbols
  148 |     actionTeams() {
  149 |         this.getRouter().dispatch('Team', 'list', {fromAdmin: true});
  150 |     }
  151 | 
  152 |     // noinspection JSUnusedGlobalSymbols
  153 |     actionRoles() {
  154 |         this.getRouter().dispatch('Role', 'list', {fromAdmin: true});
  155 |     }
  156 | 
  157 |     // noinspection JSUnusedGlobalSymbols
  158 |     actionPortalRoles() {
  159 |         this.getRouter().dispatch('PortalRole', 'list', {fromAdmin: true});
  160 |     }
  161 | 
  162 |     // noinspection JSUnusedGlobalSymbols
  163 |     actionPortals() {
  164 |         this.getRouter().dispatch('Portal', 'list', {fromAdmin: true});
  165 |     }
  166 | 
  167 |     // noinspection JSUnusedGlobalSymbols
  168 |     actionLeadCapture() {
  169 |         this.getRouter().dispatch('LeadCapture', 'list', {fromAdmin: true});
  170 |     }
  171 | 
  172 |     // noinspection JSUnusedGlobalSymbols
  173 |     actionEmailFilters() {
  174 |         this.getRouter().dispatch('EmailFilter', 'list', {fromAdmin: true});
  175 |     }
  176 | 
  177 |     // noinspection JSUnusedGlobalSymbols
  178 |     actionGroupEmailFolders() {
  179 |         this.getRouter().dispatch('GroupEmailFolder', 'list', {fromAdmin: true});
  180 |     }
  181 | 
  182 |     // noinspection JSUnusedGlobalSymbols
  183 |     actionEmailTemplates() {
  184 |         this.getRouter().dispatch('EmailTemplate', 'list', {fromAdmin: true});
  185 |     }
  186 | 
  187 |     // noinspection JSUnusedGlobalSymbols
  188 |     actionPdfTemplates() {
  189 |         this.getRouter().dispatch('Template', 'list', {fromAdmin: true});
  190 |     }
  191 | 
  192 |     // noinspection JSUnusedGlobalSymbols
  193 |     actionDashboardTemplates() {
  194 |         this.getRouter().dispatch('DashboardTemplate', 'list', {fromAdmin: true});
  195 |     }
  196 | 
  197 |     // noinspection JSUnusedGlobalSymbols
  198 |     actionWebhooks() {
  199 |         this.getRouter().dispatch('Webhook', 'list', {fromAdmin: true});
  200 |     }
  201 | 
  202 |     // noinspection JSUnusedGlobalSymbols
  203 |     actionLayoutSets() {
  204 |         this.getRouter().dispatch('LayoutSet', 'list', {fromAdmin: true});
  205 |     }
  206 | 
  207 |     // noinspection JSUnusedGlobalSymbols
  208 |     actionWorkingTimeCalendar() {
  209 |         this.getRouter().dispatch('WorkingTimeCalendar', 'list', {fromAdmin: true});
  210 |     }
  211 | 
  212 |     // noinspection JSUnusedGlobalSymbols
  213 |     actionAttachments() {
  214 |         this.getRouter().dispatch('Attachment', 'list', {fromAdmin: true});
  215 |     }
  216 | 
  217 |     // noinspection JSUnusedGlobalSymbols
  218 |     actionAuthenticationProviders() {
  219 |         this.getRouter().dispatch('AuthenticationProvider', 'list', {fromAdmin: true});
  220 |     }
  221 | 
  222 |     // noinspection JSUnusedGlobalSymbols
  223 |     actionAddressCountries() {
  224 |         this.getRouter().dispatch('AddressCountry', 'list', {fromAdmin: true});
  225 |     }
  226 | 
  227 |     // noinspection JSUnusedGlobalSymbols
  228 |     actionEmailAddresses() {
  229 |         this.getRouter().dispatch('EmailAddress', 'list', {fromAdmin: true});
  230 |     }
  231 | 
  232 |     // noinspection JSUnusedGlobalSymbols
  233 |     actionPhoneNumbers() {
  234 |         this.getRouter().dispatch('PhoneNumber', 'list', {fromAdmin: true});
  235 |     }
  236 | 
  237 |     // noinspection JSUnusedGlobalSymbols
  238 |     actionPersonalEmailAccounts() {
  239 |         this.getRouter().dispatch('EmailAccount', 'list', {fromAdmin: true});
  240 |     }
  241 | 
  242 |     // noinspection JSUnusedGlobalSymbols
  243 |     actionGroupEmailAccounts() {
  244 |         this.getRouter().dispatch('InboundEmail', 'list', {fromAdmin: true});
  245 |     }
  246 | 
  247 |     // noinspection JSUnusedGlobalSymbols
  248 |     actionActionHistory() {
  249 |         this.getRouter().dispatch('ActionHistoryRecord', 'list', {fromAdmin: true});
  250 |     }
  251 | 
  252 |     // noinspection JSUnusedGlobalSymbols
  253 |     actionImport() {
  254 |         this.getRouter().dispatch('Import', 'index', {fromAdmin: true});
  255 |     }
  256 | 
  257 |     // noinspection JSUnusedGlobalSymbols
  258 |     actionLayouts(options) {
  259 |         const scope = options.scope || null;
  260 |         const type = options.type || null;
  261 |         const em = options.em || false;
  262 | 
  263 |         this.main('views/admin/layouts/index', {scope: scope, type: type, em: em});
  264 |     }
  265 | 
  266 |     // noinspection JSUnusedGlobalSymbols
  267 |     actionLabelManager(options) {
  268 |         const scope = options.scope || null;
  269 |         const language = options.language || null;
  270 | 
  271 |         this.main('views/admin/label-manager/index', {scope: scope, language: language});
  272 |     }
  273 | 
  274 |     // noinspection JSUnusedGlobalSymbols
  275 |     actionTemplateManager(options) {
  276 |         const name = options.name || null;
  277 | 
  278 |         this.main('views/admin/template-manager/index', {name: name});
  279 |     }
  280 | 
  281 |     // noinspection JSUnusedGlobalSymbols
  282 |     actionFieldManager(options) {
  283 |         const scope = options.scope || null;
  284 |         const field = options.field || null;
  285 | 
  286 |         this.main('views/admin/field-manager/index', {scope: scope, field: field});
  287 |     }
  288 | 
  289 |     // noinspection JSUnusedGlobalSymbols
  290 |     /**
  291 |      * @param {Record} options
  292 |      */
  293 |     actionEntityManager(options) {
  294 |         const scope = options.scope || null;
  295 | 
  296 |         if (scope && options.edit) {
  297 |             this.main('views/admin/entity-manager/edit', {scope: scope});
  298 | 
  299 |             return;
  300 |         }
  301 | 
  302 |         if (options.create) {
  303 |             this.main('views/admin/entity-manager/edit');
  304 | 
  305 |             return;
  306 |         }
  307 | 
  308 |         if (scope && options.formula) {
  309 |             this.main('views/admin/entity-manager/formula', {scope: scope, type: options.type});
  310 | 
  311 |             return;
  312 |         }
  313 | 
  314 |         if (scope) {
  315 |             this.main('views/admin/entity-manager/scope', {scope: scope});
  316 | 
  317 |             return;
  318 |         }
  319 | 
  320 |         this.main('views/admin/entity-manager/index');
  321 |     }
  322 | 
  323 |     // noinspection JSUnusedGlobalSymbols
  324 |     actionLinkManager(options) {
  325 |         const scope = options.scope || null;
  326 | 
  327 |         this.main('views/admin/link-manager/index', {scope: scope});
  328 |     }
  329 | 
  330 |     // noinspection JSUnusedGlobalSymbols
  331 |     actionSystemRequirements() {
  332 |         this.main('views/admin/system-requirements/index');
  333 |     }
  334 | 
  335 |     /**
  336 |      * @returns {module:models/settings}
  337 |      */
  338 |     getSettingsModel() {
  339 |         const model = this.getConfig().clone();
  340 |         model.defs = this.getConfig().defs;
  341 | 
  342 |         this.listenTo(model, 'after:save', () => {
  343 |             this.getConfig().load();
  344 | 
  345 |             this._broadcastChannel.postMessage('update:config');
  346 |         });
  347 | 
  348 |         // noinspection JSValidateTypes
  349 |         return model;
  350 |     }
  351 | 
  352 |     // noinspection JSUnusedGlobalSymbols
  353 |     actionAuthTokens() {
  354 |         this.collectionFactory.create('AuthToken', collection => {
  355 |             const searchManager = new SearchManager(
  356 |                 collection,
  357 |                 'list',
  358 |                 this.getStorage(),
  359 |                 this.getDateTime()
  360 |             );
  361 | 
  362 |             searchManager.loadStored();
  363 |             collection.where = searchManager.getWhere();
  364 |             collection.maxSize = this.getConfig().get('recordsPerPage') || collection.maxSize;
  365 | 
  366 |             this.main('views/admin/auth-token/list', {
  367 |                 scope: 'AuthToken',
  368 |                 collection: collection,
  369 |                 searchManager: searchManager
  370 |             });
  371 |         });
  372 |     }
  373 | 
  374 |     // noinspection JSUnusedGlobalSymbols
  375 |     actionAuthLog() {
  376 |         this.collectionFactory.create('AuthLogRecord', collection => {
  377 |             const searchManager = new SearchManager(
  378 |                 collection,
  379 |                 'list',
  380 |                 this.getStorage(),
  381 |                 this.getDateTime()
  382 |             );
  383 | 
  384 |             searchManager.loadStored();
  385 | 
  386 |             collection.where = searchManager.getWhere();
  387 |             collection.maxSize = this.getConfig().get('recordsPerPage') || collection.maxSize;
  388 | 
  389 |             this.main('views/admin/auth-log-record/list', {
  390 |                 scope: 'AuthLogRecord',
  391 |                 collection: collection,
  392 |                 searchManager: searchManager
  393 |             });
  394 |         });
  395 |     }
  396 | 
  397 |     // noinspection JSUnusedGlobalSymbols
  398 |     actionAppSecrets() {
  399 |         this.getRouter().dispatch('AppSecret', 'list', {fromAdmin: true});
  400 |     }
  401 | 
  402 |     // noinspection JSUnusedGlobalSymbols
  403 |     actionJobs() {
  404 |         this.collectionFactory.create('Job', collection => {
  405 |             const searchManager = new SearchManager(
  406 |                 collection,
  407 |                 'list',
  408 |                 this.getStorage(),
  409 |                 this.getDateTime()
  410 |             );
  411 | 
  412 |             searchManager.loadStored();
  413 | 
  414 |             collection.where = searchManager.getWhere();
  415 |             collection.maxSize = this.getConfig().get('recordsPerPage') || collection.maxSize;
  416 | 
  417 |             this.main('views/admin/job/list', {
  418 |                 scope: 'Job',
  419 |                 collection: collection,
  420 |                 searchManager: searchManager,
  421 |             });
  422 |         });
  423 |     }
  424 | 
  425 |     // noinspection JSUnusedGlobalSymbols
  426 |     actionAppLog() {
  427 |         this.collectionFactory.create('AppLogRecord', collection => {
  428 |             const searchManager = new SearchManager(
  429 |                 collection,
  430 |                 'list',
  431 |                 this.getStorage(),
  432 |                 this.getDateTime()
  433 |             );
  434 | 
  435 |             searchManager.loadStored();
  436 | 
  437 |             collection.where = searchManager.getWhere();
  438 |             collection.maxSize = this.getConfig().get('recordsPerPage') || collection.maxSize;
  439 | 
  440 |             this.main('views/list', {
  441 |                 scope: 'AppLogRecord',
  442 |                 collection: collection,
  443 |                 searchManager: searchManager
  444 |             });
  445 |         });
  446 |     }
  447 | 
  448 |     // noinspection JSUnusedGlobalSymbols
  449 |     actionIntegrations(options) {
  450 |         const integration = options.name || null;
  451 | 
  452 |         this.main('views/admin/integrations/index', {integration: integration});
  453 |     }
  454 | 
  455 |     // noinspection JSUnusedGlobalSymbols
  456 |     actionExtensions() {
  457 |         this.main('views/admin/extensions/index');
  458 |     }
  459 | 
  460 |     rebuild() {
  461 |         if (this.rebuildRunning) {
  462 |             return;
  463 |         }
  464 | 
  465 |         this.rebuildRunning = true;
  466 | 
  467 |         const master = this.get('master');
  468 | 
  469 |         Espo.Ui.notify(master.translate('pleaseWait', 'messages'));
  470 | 
  471 |         Espo.Ajax
  472 |             .postRequest('Admin/rebuild')
  473 |             .then(() => {
  474 |                 const msg = master.translate('Rebuild has been done', 'labels', 'Admin');
  475 | 
  476 |                 Espo.Ui.success(msg);
  477 | 
  478 |                 this.rebuildRunning = false;
  479 |             })
  480 |             .catch(() => {
  481 |                 this.rebuildRunning = false;
  482 |             });
  483 |     }
  484 | 
  485 |     clearCache() {
  486 |         if (this.clearCacheRunning) {
  487 |             return;
  488 |         }
  489 | 
  490 |         this.clearCacheRunning = true;
  491 | 
  492 |         const master = this.get('master');
  493 | 
  494 |         Espo.Ui.notify(master.translate('pleaseWait', 'messages'));
  495 | 
  496 |         Espo.Ajax.postRequest('Admin/clearCache')
  497 |             .then(() => {
  498 |                 const msg = master.translate('Cache has been cleared', 'labels', 'Admin');
  499 | 
  500 |                 Espo.Ui.success(msg);
  501 | 
  502 |                 this.clearCacheRunning = false;
  503 |             })
  504 |             .catch(() => {
  505 |                 this.clearCacheRunning = false;
  506 |             });
  507 |     }
  508 | 
  509 |     /**
  510 |      * @returns {Object|null}
  511 |      */
  512 |     getPageDefs(page) {
  513 |         const panelsDefs = this.getMetadata().get(['app', 'adminPanel']) || {};
  514 | 
  515 |         let resultDefs = null;
  516 | 
  517 |         for (const panelKey in panelsDefs) {
  518 |             const itemList = panelsDefs[panelKey].itemList || [];
  519 | 
  520 |             for (const defs of itemList) {
  521 |                 if (defs.url === '#Admin/' + page) {
  522 |                     resultDefs = defs;
  523 | 
  524 |                     break;
  525 |                 }
  526 |             }
  527 | 
  528 |             if (resultDefs) {
  529 |                 break;
  530 |             }
  531 |         }
  532 | 
  533 |         return resultDefs;
  534 |     }
  535 | }
  536 | 
  537 | export default AdminController;
===== END FILE: client/src/controllers/admin.js =====

===== FILE: client/src/language.js =====
    1 | /************************************************************************
    2 |  * This file is part of EspoCRM.
    3 |  *
    4 |  * EspoCRM – Open Source CRM application.
    5 |  * Copyright (C) 2014-2025 Yurii Kuznietsov, Taras Machyshyn, Oleksii Avramenko
    6 |  * Website: https://www.espocrm.com
    7 |  *
    8 |  * This program is free software: you can redistribute it and/or modify
    9 |  * it under the terms of the GNU Affero General Public License as published by
   10 |  * the Free Software Foundation, either version 3 of the License, or
   11 |  * (at your option) any later version.
   12 |  *
   13 |  * This program is distributed in the hope that it will be useful,
   14 |  * but WITHOUT ANY WARRANTY; without even the implied warranty of
   15 |  * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   16 |  * GNU Affero General Public License for more details.
   17 |  *
   18 |  * You should have received a copy of the GNU Affero General Public License
   19 |  * along with this program. If not, see <https://www.gnu.org/licenses/>.
   20 |  *
   21 |  * The interactive user interfaces in modified source and object code versions
   22 |  * of this program must display Appropriate Legal Notices, as required under
   23 |  * Section 5 of the GNU Affero General Public License version 3.
   24 |  *
   25 |  * In accordance with Section 7(b) of the GNU Affero General Public License version 3,
   26 |  * these Appropriate Legal Notices must retain the display of the "EspoCRM" word.
   27 |  ************************************************************************/
   28 | 
   29 | /** @module language */
   30 | 
   31 | import {Events} from 'bullbone';
   32 | 
   33 | /**
   34 |  * A language.
   35 |  *
   36 |  * @mixes Bull.Events
   37 |  */
   38 | class Language {
   39 | 
   40 |     /** @private */
   41 |     url = 'I18n'
   42 | 
   43 |     /**
   44 |      * @class
   45 |      * @param {module:cache} [cache] A cache.
   46 |      */
   47 |     constructor(cache) {
   48 |         /**
   49 |          * @private
   50 |          * @type {module:cache|null}
   51 |          */
   52 |         this.cache = cache || null;
   53 | 
   54 |         /**
   55 |          * @private
   56 |          * @type {Object}
   57 |          */
   58 |         this.data = {};
   59 | 
   60 |         /**
   61 |          * A name.
   62 |          *
   63 |          * @type {string}
   64 |          */
   65 |         this.name = 'default';
   66 |     }
   67 | 
   68 |     /**
   69 |      * Whether an item is set in language data.
   70 |      *
   71 |      * @param {string} scope A scope.
   72 |      * @param {string} category A category.
   73 |      * @param {string} name An item name.
   74 |      * @returns {boolean}
   75 |      */
   76 |     has(name, category, scope) {
   77 |         if (scope in this.data) {
   78 |             if (category in this.data[scope]) {
   79 |                 if (name in this.data[scope][category]) {
   80 |                     return true;
   81 |                 }
   82 |             }
   83 |         }
   84 | 
   85 |         return false;
   86 |     }
   87 | 
   88 |     /**
   89 |      * Get a value set in language data.
   90 |      *
   91 |      * @param {string} scope A scope.
   92 |      * @param {string} category A category.
   93 |      * @param {string} name An item name.
   94 |      * @returns {*}
   95 |      */
   96 |     get(scope, category, name) {
   97 |         if (scope in this.data) {
   98 |             if (category in this.data[scope]) {
   99 |                 if (name in this.data[scope][category]) {
  100 |                     return this.data[scope][category][name];
  101 |                 }
  102 |             }
  103 |         }
  104 | 
  105 |         if (scope === 'Global') {
  106 |             return name;
  107 |         }
  108 | 
  109 |         return false;
  110 |     }
  111 | 
  112 |     /**
  113 |      * Translate a label.
  114 |      *
  115 |      * @param {string} name An item name.
  116 |      * @param {string|'messages'|'labels'|'fields'|'links'|'scopeNames'|'scopeNamesPlural'} [category='labels'] A category.
  117 |      * @param {string} [scope='Global'] A scope.
  118 |      * @returns {string}
  119 |      */
  120 |     translate(name, category, scope) {
  121 |         scope = scope || 'Global';
  122 |         category = category || 'labels';
  123 | 
  124 |         let res = this.get(scope, category, name);
  125 | 
  126 |         if (res === false && scope !== 'Global') {
  127 |             res = this.get('Global', category, name);
  128 |         }
  129 | 
  130 |         return res;
  131 |     }
  132 | 
  133 |     /**
  134 |      * Translation an option item value.
  135 |      *
  136 |      * @param {string} value An option value.
  137 |      * @param {string} field A field name.
  138 |      * @param {string} [scope='Global'] A scope.
  139 |      * @returns {string}
  140 |      */
  141 |     translateOption(value, field, scope) {
  142 |         let translation = this.translate(field, 'options', scope);
  143 | 
  144 |         if (typeof translation !== 'object') {
  145 |             translation = {};
  146 |         }
  147 | 
  148 |         return translation[value] || value;
  149 |     }
  150 | 
  151 |     /**
  152 |      * @private
  153 |      */
  154 |     loadFromCache(loadDefault) {
  155 |         let name = this.name;
  156 | 
  157 |         if (loadDefault) {
  158 |             name = 'default';
  159 |         }
  160 | 
  161 |         if (this.cache) {
  162 |             const cached = this.cache.get('app', 'language-' + name);
  163 | 
  164 |             if (cached) {
  165 |                 this.data = cached;
  166 | 
  167 |                 return true;
  168 |             }
  169 |         }
  170 | 
  171 |         return null;
  172 |     }
  173 | 
  174 |     /**
  175 |      * Clear a language cache.
  176 |      */
  177 |     clearCache() {
  178 |         if (this.cache) {
  179 |             this.cache.clear('app', 'language-' + this.name);
  180 |         }
  181 |     }
  182 | 
  183 |     /**
  184 |      * @private
  185 |      */
  186 |     storeToCache(loadDefault) {
  187 |         let name = this.name;
  188 | 
  189 |         if (loadDefault) {
  190 |             name = 'default';
  191 |         }
  192 | 
  193 |         if (this.cache) {
  194 |             this.cache.set('app', 'language-' + name, this.data);
  195 |         }
  196 |     }
  197 | 
  198 |     /**
  199 |      * Load data from cache or backend (if not yet cached).
  200 |      *
  201 |      * @returns {Promise}
  202 |      */
  203 |     load() {
  204 |         return this._loadInternal();
  205 |     }
  206 | 
  207 |     /**
  208 |      * @private
  209 |      * @param {boolean} [disableCache=false]
  210 |      * @param {boolean} [loadDefault=false].
  211 |      * @returns {Promise}
  212 |      */
  213 |     _loadInternal(disableCache, loadDefault) {
  214 |         if (!disableCache && this.loadFromCache(loadDefault)) {
  215 |             this.trigger('sync');
  216 | 
  217 |             return Promise.resolve();
  218 |         }
  219 | 
  220 |         return this.fetch(loadDefault);
  221 |     }
  222 | 
  223 |     /**
  224 |      * Load default-language data from the backend.
  225 |      *
  226 |      * @returns {Promise}
  227 |      */
  228 |     loadDefault() {
  229 |         return this._loadInternal(false, true);
  230 |     }
  231 | 
  232 |     /**
  233 |      * Load data from the backend.
  234 |      *
  235 |      * @returns {Promise}
  236 |      */
  237 |     loadSkipCache() {
  238 |         return this._loadInternal(true);
  239 |     }
  240 | 
  241 |     // noinspection JSUnusedGlobalSymbols
  242 |     /**
  243 |      * Load default-language data from the backend.
  244 |      *
  245 |      * @returns {Promise}
  246 |      */
  247 |     loadDefaultSkipCache() {
  248 |         return this._loadInternal(true, true);
  249 |     }
  250 | 
  251 |     /**
  252 |      * @private
  253 |      * @param {boolean} loadDefault
  254 |      * @returns {Promise}
  255 |      */
  256 |     fetch(loadDefault) {
  257 |         return Espo.Ajax.getRequest(this.url, {default: loadDefault}).then(data => {
  258 |             this.data = data;
  259 | 
  260 |             this.storeToCache(loadDefault);
  261 |             this.trigger('sync');
  262 |         });
  263 |     }
  264 | 
  265 |     /**
  266 |      * Sort a field list by a translated name.
  267 |      *
  268 |      * @param {string} scope An entity type.
  269 |      * @param {string[]} fieldList A field list.
  270 |      * @returns {string[]}
  271 |      */
  272 |     sortFieldList(scope, fieldList) {
  273 |         return fieldList.sort((v1, v2) => {
  274 |             return this.translate(v1, 'fields', scope)
  275 |                 .localeCompare(this.translate(v2, 'fields', scope));
  276 |         });
  277 |     }
  278 | 
  279 |     /**
  280 |      * Sort an entity type list by a translated name.
  281 |      *
  282 |      * @param {string[]} entityList An entity type list.
  283 |      * @param {boolean} [plural=false] Use a plural label.
  284 |      * @returns {string[]}
  285 |      */
  286 |     sortEntityList(entityList, plural) {
  287 |         let category = 'scopeNames';
  288 | 
  289 |         if (plural) {
  290 |             category += 'Plural';
  291 |         }
  292 | 
  293 |         return entityList.sort((v1, v2) => {
  294 |             return this.translate(v1, category)
  295 |                 .localeCompare(this.translate(v2, category));
  296 |         });
  297 |     }
  298 | 
  299 |     /**
  300 |      * Get a value by a path.
  301 |      *
  302 |      * @param {string[]|string} path A path.
  303 |      * @returns {*}
  304 |      */
  305 |     translatePath(path) {
  306 |         if (typeof path === 'string' || path instanceof String) {
  307 |             path = path.split('.');
  308 |         }
  309 | 
  310 |         let pointer = this.data;
  311 | 
  312 |         path.forEach(key => {
  313 |             if (key in pointer) {
  314 |                 pointer = pointer[key];
  315 |             }
  316 |         });
  317 | 
  318 |         return pointer;
  319 |     }
  320 | 
  321 |     /**
  322 |      * Do not use.
  323 |      *
  324 |      * @param {string} [scope]
  325 |      * @param {Record} [data]
  326 |      * @internal
  327 |      */
  328 |     setScopeData(scope, data) {
  329 |         this.data[scope] = data;
  330 |     }
  331 | }
  332 | 
  333 | Object.assign(Language.prototype, Events);
  334 | 
  335 | export default Language;
===== END FILE: client/src/language.js =====
