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
