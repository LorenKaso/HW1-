# What is left to do (written 2026-11-30)

Status: Phases 0–6 are in the repository and consistent with each other. Phase 6 was checked against
Phases 1–5 and the raw evidence: all counts and classifications match (3 Confirmed — L1, L7, L10;
8 False positive; 2 Unconfirmed — L5, L6; `python phase6-compare/make_chart.py` passes all 6 checks).
L1 (OS command injection, WebSocket) was moved from Unconfirmed to Confirmed on 2026-12-01 after its
injection mechanism was reproduced at runtime in the deployment's PHP (`phase5-verify/raw/L1-cmdi-poc.txt`).

## 1. Final report (assignment §10, §11) — built 2026-12-02
`report/Final_Report.pdf` (155 pages) exists, in the §11 template structure, built by
`python report/build_report.py` from `report/src/*.md` and the phase folders. Appendix J maps every
template item to its section. The items below are done except where marked open.
- [x] Cover page group member names and IDs (filled in 2026-12-02).
- [x] Responsible-disclosure section removed from the report (team decision 2026-12-02: no time to contact the maintainers).
- [x] The §2.3 deployment note (§3 below) is resolved in the report: §2.3 states `phase4-dast/compose.yaml`
      + MailHog, and the embedded Phase 1 text is updated at build time (noted in report §3).
- [x] 1 Executive Summary: app + version, technologies, LLM, SAST/DAST tools, findings per approach,
      number confirmed (3: L1, L7, L10), main conclusions, and a visualization (`phase6-compare/detection-overlap.png`).
- [x] 2 Application Selection and Description: 2.1 overview, 2.2 technology stack table
      (PHP 8.3.16, Slim 4, MariaDB 10.11, Apache 2.4.62, Backbone/Handlebars, DOMPurify 2.5.6, LightnCandy fork),
      2.3 installation (`docker compose -f phase4-dast/compose.yaml -p hw1 up -d`), 2.4 the 5 components from the proposal.
- [x] 3 Architecture and Attack Surface: reuse Phase 1 HTML/PDF as is.
- [x] 4 LLM: config table, Exp A, Exp B, comparison, findings table (from `phase2-llm/`).
- [x] 5 SAST: tool/config, results, findings table, analysis (from `phase3-sast/`).
- [x] 6 DAST: tool/config, exploration, results, manual tests, findings table (from `phase4-dast/`).
- [x] 7 Independent Verification: one block per finding in the template fields
      (Reported by / type / file and line / source / sink / data flow / controls / procedure / evidence /
      classification / impact / remediation) – content is in `phase5-verify/comparison.md` and `findings.csv`.
- [x] 8 Comparison: `phase6-compare/comparison.md`.
- [x] 9 Remediation: content is done in `phase7-remediation/` (L1 argv + Symfony `Process`, L7
      `{{{title}}}` → `{{title}}`, L10 `htmlspecialchars` in `Formatter`; after-fix runtime checks in
      `phase5-verify/raw/*-fix-after.*`; Semgrep re-run in `phase7-remediation/sast-retest/`: 499 → 496, L1 `:123` and L7 `edit.tpl:2` hits gone, L10 `Formatter.php:127` still matched by the `nl2br($X)` pattern). Still to do:
      carry it into the PDF, plus the hardening recommendations (L8 sanitizer, notification-email `{{{post}}}`,
      WYSIWYG sanitizer for `Formatter.php:120`).
- [x] 10 Conclusions and Recommendations: most effective approach, LLM limitations, SAST/DAST contribution,
      what was missed, recommended workflow.
- [x] 11 Appendices: exact prompts (`phase2-llm/prompts/shared.md`, `context-B.md`, file list), full LLM responses,
      SAST output, ZAP report, request/response logs (`phase5-verify/raw/*.txt`), source excerpts, screenshots,
      deployment/reproduction steps, commit hash `edc39c229c67cfe2198bed98a229a3719aeb01b2` (tag 9.0.0).
- [~] State clearly which findings are tool output and which were independently verified. (Stated in
      `README.md`; still needs to be carried into the PDF report's Executive Summary / §7.)
- [x] Top-level README with the submission index and reproduction instructions (`README.md`, 2026-12-01).
      It also states which material is raw tool output and which is independently verified (covers the item below).

## 2. Decisions / actions for the team
- [x] ~~**Responsible disclosure (§1.1):**~~ *Decided 2026-12-02: not done before submission.* L1 is now confirmed (OS command injection, RCE as root when
      WebSocket is enabled) and should be reported privately to the EspoCRM maintainers before anything is
      published, along with L7/L10 (HTML injection) and the weak L8 sanitizer. Record in the report whether
      this was done. Keep the repository private until then.
- [ ] **Phase 7 / instructor (§9):** 3 confirmed (L1, L7, L10), so the "at least two confirmed" threshold is
      met and Phase 7 proceeds (fixes for L1/L7/L10). The earlier plan to move Phase 7 points to Phase 6 no
      longer applies; confirm with the instructor how Phase 7 should be submitted.

## 3. Open inconsistencies (left unchanged on purpose)
- [x] **Report §2.3 note (do NOT edit Phase 1; a prior Phase 1 edit was reverted in `39fe373`).** Phase 1
      (`notes.md:6-7`, `Phase1_Section3_EspoCRM.html:169`) says deployment uses `docker/docker-compose.yml`
      with an added GreenMail container (SMTP 3025 / IMAP 3143). Verified state (2026-12-01): no
      `docker/docker-compose.yml` exists in the repo; the actual deployment is `phase4-dast/compose.yaml`
      (MariaDB + EspoCRM + MailHog, no GreenMail). MailHog (`mailhog/mailhog:v1.0.1`, UI on
      127.0.0.1:8025, SMTP 1025 on the compose network only) was the outbound mail sink for the Phase 5 L10
      send test and the Phase 7 L10 after-fix check; it was added to `compose.yaml` in `ca6d654`, and the
      EspoCRM SMTP settings that point at it are in `phase5-verify/verify-config.md` ("Mail sink setup
      for L10"). No inbound mail server was run (L11 used an API probe). §2.3 should state the real compose
      file, the MailHog service, and the SMTP runtime step. Left open because it is report prose, not a repo fix.
- [x] **Phase 1 small citation errors — corrected in `Phase1_Section3_EspoCRM.html` on 2026-12-01** (line
      numbers and the context-B path; the Backbone "to confirm" wording was left as is). The committed
      `Phase1_Section3_EspoCRM.pdf` was NOT regenerated: it is the pre-revert print, which already has these
      line numbers and also the corrected deployment text (`phase4-dast/compose.yaml`, GreenMail not used,
      Backbone decoding confirmed) that the HTML lost in the `39fe373` revert. So HTML and PDF still differ
      in those deployment/Backbone sentences; decide which version is final. Checked against `edc39c2`:
      `view-helper.js` `<`-escape is `:706` (Phase 1 F4 says `:707`; Phase 5 L12 uses the correct `:706`);
      `page-title.js` `.text()` is `:103` (Phase 1 §3.2 note says `:102`); `wysiwyg.js` `getValueForDisplay`→`sanitizeHtml`
      is `:266-302` (Phase 1 F5 says `:270-300`); Phase 1's closing note points to `phase2-llm/context-B.md`, the file
      is `phase2-llm/prompts/context-B.md`; Phase 1 says Backbone's route-param decoding is "to confirm in the
      browser" — it was confirmed in Phase 5 (`phase5-verify/raw/L7-backbone-decode.txt`).
- [x] Phase 1 F9 vs Phase 5 L1 authentication wording reconciled (2026-12-01): Phase 1 F9 was the precise
      version, so Phase 5 L1 (B. Source) was fixed to match it — Sink 2 (`authToken`, `:414`) is reachable
      **before** authentication but safe (allow-list); Sink 1 (topicId, `:123`, the confirmed breakout) needs an
      authenticated client (connection bound to a user via `getUserIdByConnection`, `:110`). Phase 1 unchanged.
- [x] Phase 5 L1 now notes the `isTopicAllowed()` check in `onSubscribe` (`Pusher.php:103`, `:279-284`):
      it checks only the first dot-separated segment, so it is not a control against the L1 payload (added in the
      L1 classification on 2026-12-01).
- [x] `phase4-dast/todo` removed (2026-12-01). Its two remaining open items were verified done first: the
      http/https line is in `phase4-dast/dast-config.md:22`, and the ZAP report is in
      `phase4-dast/raw/2026-11-29-ZAP-Report-localhost.html` (not left under `C:\Users\ASUS`).

## 4. Changes made in this round (for review)
- **Final report (2026-12-02):** added `report/` (sources, builder, HTML, PDF). While building it, two
  rows of `phase5-verify/findings.csv` (L1, L2) turned out to be malformed CSV: their
  `verification_basis` field contained unquoted commas, so L1 had 13 fields and L2 had 12, instead of 11.
  The fields were re-joined and quoted. No text changed, and `make_chart.py` still passes all 6 checks.
  The builder now refuses malformed CSV rows.
- **MailHog in the deployment (2026-12-02):** MailHog was added to `phase4-dast/compose.yaml` (`ca6d654`) and
  its SMTP setup was documented in `phase5-verify/verify-config.md` (`e4a1128`). The text that describes the
  deployment now says so: `README.md` (deploy + L10 reproduction), `phase4-dast/dast-config.md` (target
  table), `phase4-dast/manual-tests.md` (L10 was tested at runtime in Phase 5, not only by code review),
  and the §2.3 note above. Phase 1 was left unchanged (see §3).
- **TODO sweep (2026-12-01):** added top-level `README.md` (submission index, reproduction, tool-output-vs-
  verified statement); verified and removed the leftover `phase4-dast/todo` (both its items were already done);
  sharpened the GreenMail §2.3 note with the verified state (no `docker/docker-compose.yml`; real deployment is
  `phase4-dast/compose.yaml`; MailHog, not GreenMail, was the mail sink). The remaining open items all need the
  group: the assembled PDF report (§10/§11), the cover-page names/IDs, responsible disclosure, and the Phase 7
  submission form.
- **L1 confirmed (2026-12-01):** ran the exact `Pusher.php` command-build logic with the real `webSocket.json`
  template in the deployment's PHP 8.3.16 and executed it via `shell_exec`; the injected command ran
  (`id` → `uid=0(root)`). Reclassified L1 Unconfirmed → Confirmed across Phase 5 (`comparison.md`, `findings.csv`,
  `verify-config.md`) and Phase 6 (`comparison.md`, `matrix.csv`, `make_chart.py`); new evidence
  `phase5-verify/raw/L1-cmdi-poc.txt` and `.php`. Tally is now 3C/8FP/2U (also reflects L7/L10 Confirmed and
  L11 False positive, which Phase 6 had been stale on). `make_chart.py` passes all 6 checks.
- Phase 6: "about 96%" corrected to 469 of 480 locations (98%); added that the only taint rule
  (`espo-request-to-shell`) returned 0 hits; noted that ZAP's "CSP Header Not Set" covers only JSON/sitemap responses.
- Phase 4: ZAP SQLi instances listed as in the report (`after`, `maxSize` x2, `offset` on `/api/v1/Stream`;
  `orderBy` on `/api/v1/User/{id}/stream`; no `order`); "reached by DAST" made 4 everywhere (L4, L8, L9, L12);
  SAST column for D1–D4 in `findings.csv` corrected (S6/S5 do flag D3/D4 sinks).
- Phase 3: `findings.csv` initial assessments use the three standard labels and match `sast-results-table.csv`;
  audit-noise count 483 -> 481 (2 js-audit hits are S7).
