# Phase 1 – Recon working notes (EspoCRM 9.0.0)

> **Working notes, kept as a record of the process (last edited 2026-11-26).** The Phase 1 deliverable is
> `Phase1_Section3_EspoCRM.pdf`. The "Initial view" column and the TODO list below date from before
> Phases 2–5 and are not conclusions. Final classifications are in `phase5-verify/`. Two notes are
> superseded: the GreenMail container was planned but not used (the deployment is `phase4-dast/compose.yaml`,
> identical to the proposal), and the WebSocket topic sink (`Pusher.php:123`) is not a likely false positive
> (Phase 5, L1).

## Version pinning
- Tag `9.0.0` → annotated tag object `4e7f1692af2cdcf18cd917c14baedf43ec19ee41` (the hash in the proposal)
  → commit `edc39c229c67cfe2198bed98a229a3719aeb01b2` (2025-01-19). Report both; same code.
- Docker image used for DAST: `espocrm/espocrm:9.0.0-apache` (see `docker/docker-compose.yml`).
- Local modification to compose vs. proposal: added a `greenmail` container (SMTP 3025 / IMAP 3143) for the inbound email test path.

## Server-side SQL path – existing controls (candidate flows F1/F2)
- `orderBy` param → `application/Espo/Core/Select/Order/Applier.php`
  - L73: complex expressions forbidden in orderBy
  - L77: per-field "order disabled" check
  - L173-175: `hasAttribute()` allow-list → `BadRequest("Order by non-existing field")`
- `where[]` param → `application/Espo/Core/Select/Where/Checker.php`
  - L112: sub-queries forbidden; L118: complex expressions forbidden
  - L144-160: attribute/relation must exist on entity
  - L167-187: link permission checks
- Query building → `application/Espo/ORM/QueryComposer/BaseQueryComposer.php`
  - L223 `quoteIdentifier()`, L2277 `quote()` (value quoting via PDO quote), L2944 `sanitize()` = `[^A-Za-z0-9_]` strip,
    L2954 `sanitizeSelectAlias()` (permits `' " ( ) , . -` → worth a closer look: where are aliases user-influenced?)

## OS command sinks (application/Espo)
| File:line | Sink | Input | Control | Initial view |
|---|---|---|---|---|
| Core/WebSocket/Pusher.php:414 | `shell_exec(php command.php AuthTokenCheck <token>)` | `authToken` from WebSocket query string (unauthenticated client) | L387 `preg_replace('/[^a-zA-Z0-9\-]+/','',…)`; WebSocket disabled by default | Likely FALSE POSITIVE – good SAST-FP case study |
| Core/WebSocket/Pusher.php:123 | `shell_exec($checkCommand)` | topic id parts | L267 `escapeshellarg($value)` | Likely FP – verify topic parsing L217-277 |
| Core/Console/Commands/Upgrade.php:366 | `shell_exec($command)` | CLI only | not web-reachable | Out of web attack surface |
| Core/Console/IO.php:88/94 | `shell_exec('stty …')` | constant | – | Not a sink |

## Client-side XSS controls
- DOMPurify used in: `client/src/view-helper.js` (`sanitizeHtml`), `views/fields/wysiwyg.js` (L277-315: `sanitizeHtml` / `sanitizeHtmlLight`, optional iframe rendering L361+), `helpers/misc/summernote-custom.js`, `views/email/modals/insert-field.js`, `views/notification/items/message.js`, `views/import/step1.js`, `ui.js`.
- `client/res/templates`: 148 files contain `{{{…}}}` – the large majority are child-view placeholders (`{{{record}}}`, `{{{var key this}}}`), which are safe. TODO: filter to triple-stash of *data* (e.g. `{{{text}}}`, `{{{value}}}`, `{{{operatorString}}}`, `{{{translate …}}}`) and trace where those values come from.

## TODO next
- [ ] Trace Note.post rendering (stream) – markdown → HTML path in client
- [ ] Trace KB body + Email body → wysiwyg.js: which sanitize mode, iframe on/off per entity
- [ ] EmailTemplate placeholder processor (`application/Espo/Tools/EmailTemplate/`)
- [ ] Settings `applicationName` / field labels → where rendered, escaped?
- [ ] Check GitHub Security Advisories for espocrm fixed after 9.0.0 (known ground truth)
- [ ] Fill inputs table (≥10) and flows (≥5) in `inputs.md` / `flows.md`

## Review changes (2026-11-26)
- Removed flow F11 (record field -> email-template placeholder -> outgoing email). Flow IDs were NOT renumbered (F1-F10, F12).
- Removed inputs: attachment name (old #9), record values in templates (old #13), applicationName (old #14;
  text sink only: page-title.js:102 and controllers/base.js:163 use jQuery .text()).
- Inputs renumbered: old 10->9, 11->10, 12->11, 15->12, 16->13, 17->14, 18->15.
- F9 wording fixed: only the authToken sink (Pusher.php:414) is pre-auth; the topic sink (:123) needs a bound user (:110).
- F2 now states the expected outcome (FP) explicitly.
- Appendix A moved to phase2-llm/context-B.md and rewritten without verdict labels (Tip 6).
- Phase1_Section3_EspoCRM.tex is older than the HTML/PDF and was not updated.
- Originals backed up before editing (scratchpad, session-only).

## Review changes, round 2 (2026-11-26)
- F10 moved from the flows to an "out-of-scope observation" box: sink is the recipient's mail client (HTML injection, not XSS).
  Input 8 kept (it feeds F4). EmailNotification/Processor.php removed from the Phase 2 file list.
- F7 split into F7a (stored XSS, template editor) and F7b (server-side template injection, LightnCandy).
- F2 and F12: removed predetermined "false positive" wording; replaced with a cautious initial assessment.
- F9: added that dynamic testing needs useWebSocket enabled locally, otherwise static analysis only.
- Count: 10 flows (F1-F9, F12; F7 = F7a + F7b), 15 inputs.

## Review changes, round 3 (2026-11-26)
- F7a (stored XSS in the template editor) deleted; F7b (server-side template injection, LightnCandy) kept as F7,
  because it is the only flow of its class (stored XSS is still covered by F4-F6).
- Out-of-scope F10 box (notification emails) deleted.
- Flows renumbered without gaps: old F12 (unsubscribe, reflected XSS) -> F10. F1-F9 unchanged.
- Phase 2: views/email-template/fields/body.js removed from the file list (it only served F7a).

## Review changes, round 4 (2026-11-26)
- F7: attack conditions rewritten (attacker must be able to edit a template that the server renders; compilation alone is not a vulnerability).
- F6: sink narrowed to the HTML body in the same-origin iframe; subject / From name kept only as extra sources to check (no unsafe sink located).
- Diagram label "Template / HTML injection sink" -> "Template evaluation sink (SSTI)".

## Fix (2026-11-26)
- Path corrected: UnsubscribeService.php is at application/Espo/Modules/Crm/Tools/MassEmail/ (line numbers 273-313 were right).

## Phase 2 prompt size (2026-11-26)
- BaseQueryComposer.php sent as an excerpt (whole functions incl. docblocks): 1-205,223-231,617-699,880-1133,
  1180-1246,1257-1363,1392-1525,2156-2296,2368-2894,2919-2963,3436-3508 = 1,645 of 3,743 lines. Original line
  numbers kept; omitted blocks marked. Same excerpt in A and B. check_citations.py flags citations of omitted
  lines as not_in_excerpt.
