# 11. Appendices {#s11}

The appendices contain the material that §11 of the assignment requires: the full prompts and LLM responses (A, B), the SAST reports (C), the DAST reports (D), the test requests and responses (E), source-code excerpts (F), screenshots (G), deployment and reproduction instructions with version details (H), and the remediation patch (I). Appendix J maps every item of the report template to its place in this report.

**Submission package.** The report is delivered in a ZIP file, `HW1_EspoCRM_Submission.zip`, that keeps the repository layout, so every path cited in this report can be opened in it directly. Its `SUBMISSION_README.md` lists the contents. Some raw files are too large to print, so they are included as separate, unchanged files:

- `phase2-llm/prompts/prompt-A.md` and `prompt-B.md`: the exact prompt files that were attached, about 550 KB each.
- `phase3-sast/raw-custom/semgrep-custom.json`, `.sarif` and `.txt`: the complete Semgrep output.
- `phase4-dast/raw/2026-11-29-ZAP-Report-localhost.html`: the complete ZAP report, 4.5 MB.

Everything else is reproduced below.

## Appendix A – Exact LLM prompts {#app-a}

Both prompt files were built from the pinned commit:

- **`prompt-A.md`** = `shared.md` (A.1) + `bundle.md`.
- **`prompt-B.md`** = `shared.md` + the heading `## Additional application context (from reconnaissance)` + `context-B.md` (reproduced in §4.3) + the same `bundle.md`.

`bundle.md` contains the 32 files listed in A.3, each line prefixed with its original line number and each omitted block marked. Each file was attached to a new incognito chat with this message, identical in both chats:

```text
The attached file contains your complete instructions and the source code to review. Read the whole file and follow the instructions in it.
```

### A.1 Shared instructions (`phase2-llm/prompts/shared.md`), identical in both experiments {#a1}

@@pre phase2-llm/prompts/shared.md

### A.2 Experiment B context block (`phase2-llm/prompts/context-B.md`) {#a2}

Reproduced in full in [§4.3](#s4-3).

### A.3 Source files sent to the model (`phase2-llm/inputs/file-list.txt`) {#a3}

@@pre phase2-llm/inputs/file-list.txt

## Appendix B – LLM responses (complete and unedited) {#app-b}

The two responses are reproduced in full. They were saved verbatim from the chat and are rendered here from their Markdown. The text is unchanged; only the formatting is applied.

### B.1 Experiment A response (`phase2-llm/responses/A-run1.md`) {#b1}

@@md phase2-llm/responses/A-run1.md | 3

### B.2 Experiment B response (`phase2-llm/responses/B-run1.md`) {#b2}

@@md phase2-llm/responses/B-run1.md | 3

### B.3 Citation checks {#b3}

Every `file:line` citation in the responses was checked against the code at `edc39c2`, and confirmed not to be in an omitted part of the excerpt. Every quoted code block was checked to appear unchanged in the code the model was given. The per-citation results are in `phase2-llm/responses/*-run1.citations.csv` and `*.snippets.csv`. The five citations with an ambiguous short file name were resolved by hand:

@@csv phase2-llm/responses/ambiguous-citations-resolved.csv | response:Run | cited:Cited | context_in_response:Context in the response | resolved_path:Resolved path | result:Result

## Appendix C – SAST reports {#app-c}

### C.1 Custom Semgrep rules (`phase3-sast/custom-rules/`) {#c1}

@@pre phase3-sast/custom-rules/php-injection.yaml

@@pre phase3-sast/custom-rules/php-html-injection.yaml

@@pre phase3-sast/custom-rules/js-dom-xss.yaml

@@pre phase3-sast/custom-rules/tpl-triple-stash.yaml

### C.2 Console output {#c2}

Reproduced in [§5.2](#s5-2).

### C.3 Complete list of the 499 Semgrep results {#c3}

@@semgrep-hits

### C.4 Phase 7 re-test: before versus after the patch {#c4}

@@pre phase7-remediation/sast-retest/retest-summary.txt

## Appendix D – DAST reports {#app-d}

### D.1 ZAP report {#d1}

The full report is `phase4-dast/raw/2026-11-29-ZAP-Report-localhost.html`: ZAP 2.17.0, generated on Sun, 29 Nov 2026 02:19:10, for the site `http://localhost:8080`. It lists 25 alert types (4 High, 9 Medium, 6 Low, 6 Informational). The complete alert summary and all five SQL injection instances, with ZAP's own reasoning, are reproduced in [§6.3](#s6-3). Our verdict on them is in §7, D1.

### D.2 Alert lists in the ZAP UI {#d2}

@@img phase4-dast/raw/zap-alerts-list-2.png | **Figure D.1** – ZAP alert list (part 2). Part 1 is Figure 6.3. | 75%

### D.3 Coverage: site tree and spider URLs {#d3}

@@img phase4-dast/raw/sites-tree.png | **Figure D.2** – The full ZAP site tree after the spider and the AJAX spider. | 45%

@@spider

## Appendix E – Test requests and responses (Phase 5 evidence) {#app-e}

These are the captured logs from `phase5-verify/raw/`, unedited. HTTP Basic credentials are shown as `[redacted]`. Secrets such as `hashSecretKey` were never printed; only their length was recorded where needed.

### E.1 L1: command-injection runtime proof (`L1-cmdi-poc.txt`) {#e1}
@@pre phase5-verify/raw/L1-cmdi-poc.txt

### E.2 L1: harness (`L1-cmdi-poc.php`) {#e2}
@@pre phase5-verify/raw/L1-cmdi-poc.php

### E.3 L2: `where[]` complex-expression requests (`L2-where-sqli.txt`) {#e3}
@@pre phase5-verify/raw/L2-where-sqli.txt

### E.4 L2: audit of the builder call sites (`L2-callsites-audit.txt`) {#e4}
@@pre phase5-verify/raw/L2-callsites-audit.txt

### E.5 L4: full-text SQL captured in `general_log` (`L4-fulltext-sqli.txt`) {#e5}
@@pre phase5-verify/raw/L4-fulltext-sqli.txt

### E.6 L5: LightnCandy flag values in the vendored fork (`L5-lightncandy-flags.txt`) {#e6}
@@pre phase5-verify/raw/L5-lightncandy-flags.txt

### E.7 L5: template `prepare` probes (`L5-ssti-prepare.txt`) {#e7}
@@pre phase5-verify/raw/L5-ssti-prepare.txt

### E.8 L10: `prepare` output with the description placeholder (`L6-L10-prepare-body.txt`) {#e8}
@@pre phase5-verify/raw/L6-L10-prepare-body.txt

### E.9 L10: delivered email, MIME parts (`L6-L10-email-capture.txt`) {#e9}
@@pre phase5-verify/raw/L6-L10-email-capture.txt

### E.10 L6/L10: Michelf Markdown defaults (`L6-L10-michelf-defaults.txt`) {#e10}
@@pre phase5-verify/raw/L6-L10-michelf-defaults.txt

### E.11 L7: browser run (`L7-template-manager.json`) {#e11}
@@pre phase5-verify/raw/L7-template-manager.json

### E.12 L7: Backbone route-parameter decoding (`L7-backbone-decode.txt`) {#e12}
@@pre phase5-verify/raw/L7-backbone-decode.txt

### E.13 L7: CSP header (`L7-csp-header.txt`) {#e13}
@@pre phase5-verify/raw/L7-csp-header.txt

### E.14 Security headers of the HTML pages (`security-headers.txt`) {#e14}
@@pre phase5-verify/raw/security-headers.txt

### E.15 L8: the server stores the template body as submitted (`L8-emailtemplate-store.txt`) {#e15}
@@pre phase5-verify/raw/L8-emailtemplate-store.txt

### E.16 L8/L5: access check for a regular user (`L8-nonadmin-acl.txt`) {#e16}
@@pre phase5-verify/raw/L8-nonadmin-acl.txt

### E.17 L8: ten bypass vectors in two CSP modes (`L8-bypass-vectors.json`) {#e17}
@@pre phase5-verify/raw/L8-bypass-vectors.json

### E.18 L8: benign control (`L8-control-benign.json`) {#e18}
@@pre phase5-verify/raw/L8-control-benign.json

### E.19 L8: CSP violation reports (`L8-violation-location.json`) {#e19}
@@pre phase5-verify/raw/L8-violation-location.json

### E.20 L9: unsubscribe with invalid and valid hashes (`L9-unsubscribe.txt`) {#e20}
@@pre phase5-verify/raw/L9-unsubscribe.txt

### E.21 L9: `json_encode` escaping in the container (`L9-json-encode.txt`) {#e21}
@@pre phase5-verify/raw/L9-json-encode.txt

### E.22 L11: email iframe render (`L11-email-render.json`) {#e22}
@@pre phase5-verify/raw/L11-email-render.json

### E.23 L12: stream post stored through the API (`L12-stream-post.txt`) {#e23}
@@pre phase5-verify/raw/L12-stream-post.txt

### E.24 L12: stream render in the browser (`L12-stream-render.json`) {#e24}
@@pre phase5-verify/raw/L12-stream-render.json

### E.25 Phase 7, L1: after-fix harness (`L1-fix-after.php`) {#e25}
@@pre phase5-verify/raw/L1-fix-after.php

### E.26 Phase 7, L1: after-fix result (`L1-fix-after.txt`) {#e26}
@@pre phase5-verify/raw/L1-fix-after.txt

### E.27 Phase 7, L7: after-fix result (`L7-fix-after.txt`) {#e27}
@@pre phase5-verify/raw/L7-fix-after.txt

### E.28 Phase 7, L10: after-fix result (`L10-fix-after.txt`) {#e28}
@@pre phase5-verify/raw/L10-fix-after.txt

## Appendix F – Source-code excerpts (commit edc39c2) {#app-f}

Each excerpt is read with `git show edc39c229c67cfe2198bed98a229a3719aeb01b2:<path>` when the report is built, so the line numbers always match the pinned version.

### F.1 L1: WebSocket `Pusher.php` and `webSocket.json` {#f1}
@@git application/Espo/Core/WebSocket/Pusher.php | 95-125, 197-284, 377-416
@@git application/Espo/Resources/metadata/app/webSocket.json | 1-13

### F.2 L2: the complex-expression ban {#f2}
@@git application/Espo/Core/Select/Where/Checker.php | 101-120
@@git application/Espo/ORM/QueryComposer/Util.php | 34-57

### F.3 L3: custom-where `{value}` and value quoting {#f3}
@@git application/Espo/ORM/QueryComposer/BaseQueryComposer.php | 2277-2296, 2864-2894

### F.4 L4: full-text filter preparation and composition {#f4}
@@git application/Espo/Core/Select/Text/FullTextSearch/DefaultDataComposer.php | 86-145
@@git application/Espo/ORM/QueryComposer/BaseQueryComposer.php | 905-916

### F.5 L5: Htmlizer render and compile {#f5}
@@git application/Espo/Core/Htmlizer/Htmlizer.php | 100-159

### F.6 L6: Htmlizer helpers that return `SafeString` {#f6}
@@git application/Espo/Core/Htmlizer/Htmlizer.php | 595-646, 766-805

### F.7 L10: email-template formatter and placeholder substitution {#f7}
@@git application/Espo/Tools/EmailTemplate/Formatter.php | 100-177
@@git application/Espo/Tools/EmailTemplate/Processor.php | 255-288

### F.8 L10, related: stream-notification emails (SAST S3) {#f8}
@@git application/Espo/Tools/EmailNotification/Processor.php | 324-330, 490-494, 795-799

### F.9 L7: Template Manager title construction {#f9}
@@git client/src/views/admin/template-manager/edit.js | 66-130
@@git client/src/language.js | 100-131

### F.10 L8: the regex sanitizer and the views that enable it {#f10}
@@git client/src/view-helper.js | 777-881
@@git client/src/views/email-template/fields/body.js | 31-36
@@git client/src/views/fields/wysiwyg.js | 280-316

### F.11 L9: unsubscribe entry point and inline-script rendering {#f11}
@@git application/Espo/Modules/Crm/EntryPoints/Unsubscribe.php | 55-107
@@git application/Espo/Core/Utils/Client/ActionRenderer.php | 76-92
@@git application/Espo/Modules/Crm/Tools/MassEmail/UnsubscribeService.php | 320-337
@@git application/Espo/Core/Utils/Hasher.php | 43-48

### F.12 L11: email-body iframe rendering {#f12}
@@git client/src/views/fields/wysiwyg.js | 370-420, 598-603
@@git client/src/views/email/fields/body.js | 156-230

### F.13 L12: stream post rendering {#f13}
@@git client/src/views/stream/fields/post.js | 47-110

## Appendix G – Screenshots and other supporting evidence {#app-g}

**Index of all screenshots in this report:**

| Evidence | File | Shown in |
|---|---|---|
| Detection overlap chart | `phase6-compare/detection-overlap.png` | Figure 1.1 |
| ZAP site tree (API, client, full) | `phase4-dast/raw/sites-tree-api.png`, `sites-tree-client.png`, `sites-tree.png` | Figures 6.1, 6.2, D.2 |
| ZAP alert lists | `phase4-dast/raw/zap-alerts-list-1.png`, `-2.png` | Figures 6.3, D.1 |
| D1, D2, D3, D5 manual tests | `phase4-dast/raw/d1-…`, `d2-…`, `d3-…`, `d5-…` | Figures 6.4–6.7 |
| D1 / D2 ZAP request editor, D6 request and response | `phase4-dast/raw/after.png`, `sqli-orderby-rejected.png`, `d6-search-quote-200-rq.png`, `d6-…-rs.png` | Figures G.3–G.6 |
| L7 before and after the fix | `phase5-verify/raw/L7-template-manager.png`, `L7-fix-after.png` | Figures 7.1, 9.1 |
| L8 with the CSP enforced and bypassed | `phase5-verify/raw/L8-browser-enforced.png`, `L8-browser-bypassed.png` | Figures 7.3, 7.2 |
| L10 before and after the fix | `phase5-verify/raw/L6-L10-email-capture.png`, `L10-fix-after.png` | Figures 7.4, 9.2 |
| L11 iframe render | `phase5-verify/raw/L11-email-render.png` | Figure G.1 |
| L12 stream render | `phase5-verify/raw/L12-stream-render.png` | Figure G.2 |

@@img phase5-verify/raw/L11-email-render.png | **Figure G.1** – L11: an API-created email with `<img onerror>`, `<script>` and an mXSS vector, opened in the email detail view (CSP as shipped). The iframe shows only the sanitized remainder, and nothing executed. | 75%

@@img phase5-verify/raw/L12-stream-render.png | **Figure G.2** – L12: the stream post with `<img onerror>` and `<script>` is rendered as encoded text. | 75%

@@img phase4-dast/raw/after.png | **Figure G.3** – D1: the ZAP request editor with the `after` boolean test on `/api/v1/Stream`. | 80%

@@img phase4-dast/raw/sqli-orderby-rejected.png | **Figure G.4** – D2: `orderBy` outside the allow-list is rejected before any SQL is built. | 80%

@@img phase4-dast/raw/d6-search-quote-200-rq.png | **Figure G.5** – D6: the Accounts search request with a single quote in `q`. | 80%

@@img phase4-dast/raw/d6-search-quote-200-rs.png | **Figure G.6** – D6: the response, HTTP 200 with an empty list and no SQL error. | 80%

## Appendix H – Deployment, reproduction, version and configuration details {#app-h}

### H.1 Versions {#h1}

| Item | Version / identifier |
|---|---|
| Application | EspoCRM **9.0.0**. Tag `9.0.0` → commit **`edc39c229c67cfe2198bed98a229a3719aeb01b2`** (2025-01-19). The annotated tag object is `4e7f1692af2cdcf18cd917c14baedf43ec19ee41`, the hash quoted in the proposal. Source: <https://github.com/espocrm/espocrm>, included as the submodule `espocrm/`. |
| Application image | `espocrm/espocrm:9.0.0-apache`: PHP 8.3.16 (CLI, NTS), Apache 2.4.62 (Debian), ZeroMQ extension included |
| Database | `mariadb:10.11` |
| Mail sink | `mailhog/mailhog:v1.0.1` |
| Client libraries (bundled) | Backbone 1.x, jQuery 3.7, Handlebars 4.7, marked 4.0, DOMPurify 2.5.6, Summernote 0.8.20 |
| Server libraries | Slim 4.14; LightnCandy fork `dev-espo` (`yurikuzn/lightncandy` @ `207d424`); Michelf Markdown; laminas-mail; Ratchet 0.4; Symfony Process |
| LLM | Claude Opus 5.5 (`claude-opus-5-5`), claude.ai web, effort medium, 2026-11-26 |
| SAST | Semgrep CE 1.186.0, image `semgrep/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1` |
| DAST | OWASP ZAP 2.17.0 with Chrome; report generated 2026-11-29 |
| Verification | Headless Microsoft Edge (version 157) driven by Playwright; MariaDB `general_log`; PHP in the container |
| Host | Windows 11, Docker Desktop (Docker Engine 29.9.3), Git Bash |

### H.2 Reproduction {#h2}

All commands run from the repository root (`HW1/`).

```bash
# 0. Source at the pinned commit (needed for code reading and SAST)
git submodule update --init espocrm
git -C espocrm rev-parse HEAD        # edc39c229c67cfe2198bed98a229a3719aeb01b2

# 1. Deploy the target (all ports bound to 127.0.0.1)
docker compose -f phase4-dast/compose.yaml -p hw1 up -d
#    EspoCRM http://localhost:8080 (admin / Admin1234) · MailHog UI http://localhost:8025

# 2. Phase 2 and 3: the exact prompts are in phase2-llm/prompts/ (attach each file to a new chat with the
#    message in Appendix A). Semgrep: run image semgrep/semgrep@sha256:6e1b0434...c8f1 with
#    --config phase3-sast/custom-rules --exclude tests --exclude client/lib on the espocrm/ checkout.

# 4. Phase 4: in ZAP 2.17.0 set the proxy to 8090, open Chrome from ZAP, log in as admin,
#    define the context http://localhost:8080, run Spider + AJAX Spider, then Active Scan
#    (default policy); manual tests as in §6.4.

# 5. Phase 5: the L1 runtime proof (harmless: the php command.php prefix is replaced by `true`)
docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t \
  espocrm/espocrm:9.0.0-apache /t/L1-cmdi-poc.php
#    L10: set Administration > Settings > Outbound Emails to SMTP mailhog:1025, no auth, no TLS,
#    put the payload in an Account description, send an email from a template that uses
#    {Account.description}, and open it in MailHog.

# 6. Phase 7: apply the fixes and re-run the L1 after-fix check
git -C espocrm apply ../phase7-remediation/espocrm-remediation.patch
docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t \
  espocrm/espocrm:9.0.0-apache /t/L1-fix-after.php
```

**What cannot be re-run from the repository alone:** the browser and API probe scripts of Phase 5 (for L2, L4, L5, L7, L8, L9, L11 and L12) ran from a scratch workspace and were not kept. Their complete captured output is in Appendix E. The two L1 harnesses are kept and can be re-run.

### H.3 Repository layout {#h3}

| Folder | Contents |
|---|---|
| `phase0-proposal/` | Application-selection proposal (PDF) |
| `phase1-recon/` | Architecture and attack surface (HTML + PDF), working notes |
| `phase2-llm/` | Prompts, both raw responses, citation-check results, findings table |
| `phase3-sast/` | Custom rules, raw Semgrep output (JSON, SARIF, TXT), results tables |
| `phase4-dast/` | `compose.yaml`, ZAP configuration, manual tests, full ZAP report, screenshots, results tables |
| `phase5-verify/` | Per-finding verification, `findings.csv` (the authoritative verdicts), environment, raw evidence |
| `phase6-compare/` | Consolidated matrix and chart |
| `phase7-remediation/` | `espocrm-remediation.patch`, the patched files, the SAST re-test results |
| `report/` | This report: `Final_Report.pdf` and `Final_Report.html` |

## Appendix I – Remediation patch (`phase7-remediation/espocrm-remediation.patch`) {#app-i}

@@pre phase7-remediation/espocrm-remediation.patch

## Appendix J – Report-template compliance checklist (§10 and §11 of the assignment) {#app-j}

| Template item (§11) | Where in this report |
|---|---|
| 1 · Application name and version; main technologies; LLM used; SAST and DAST tools | §1.1 |
| 1 · Number of findings reported by each approach; number confirmed; main conclusions; visualization | §1.2 (table, tiles, Figure 1.1), §1.3, §1.4 |
| 2.1 Application overview · 2.2 Technology stack table (all six rows) | §2.1, §2.2 |
| 2.3 Installation and configuration, with commands | §2.3, Appendix H |
| 2.4 Three to five selected components, and why they are relevant | §2.4 (five components plus three cross-cutting surfaces) |
| 3.1 Architecture diagram · 3.2 User-controlled inputs · 3.3 Source-to-sink analysis (source and sink file:line, input, processing, controls, reason) | §3.1 (Figure 3.1), §3.2 (15 inputs), §3.3 (10 flows) |
| 4.1 LLM configuration (provider, model, version, date, settings) | §4.1 |
| 4.2 Experiment A: exact prompt, files, response, findings, observations | §4.2, Appendices A.1, A.3, B.1 |
| 4.3 Experiment B: exact prompt, additional context, response, findings, observations | §4.3, Appendices A.1, B.2 |
| 4.4 Comparison · 4.5 LLM findings table (ID, type, file and line, source, sink, explanation, assessment) | §4.4, §4.5 |
| 5.1 Tool and configuration · 5.2 Results · 5.3 Findings table · 5.4 Analysis | §5.1–§5.4, Appendix C |
| 6.1 Tools and configuration · 6.2 Exploration · 6.3 Results · 6.4 Manual testing · 6.5 Findings table | §6.1–§6.5, Appendix D |
| 7 · For every unique finding: reported by, type, file and line, source, sink, data flow, controls, procedure, evidence, classification, impact, remediation | §7, one block for each of the 13 findings, plus the consolidated table §7.2 |
| 8.1 Consolidated findings matrix · 8.2 All Phase 6 questions (Q1–Q11) | §8.1, §8.2 |
| 9 · For each fixed vulnerability: root cause, original code, fixed code, explanation, regression test, SAST/DAST retest | §9.1 (L1), §9.2 (L10), §9.3 (L7), §9.4 |
| 10 · Most effective approach; LLM limitations; SAST and DAST contribution; what was missed; recommended workflow | §10.1–§10.5 |
| 11 · Prompts and responses; SAST and DAST reports; requests and responses; source excerpts; screenshots; deployment and reproduction; release and commit hash | Appendices A–I (commit hash: H.1) |
| §10 · A clear distinction between tool-generated findings and independently verified findings | §1.5, the TOOL OUTPUT / VERIFIED labels in §4–§7 |
| §10 · Source code: modified files or a patch | §9, Appendix I |
