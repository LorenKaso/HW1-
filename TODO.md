# What is left to do (written 2026-11-30)

Status: Phases 0–6 are in the repository and consistent with each other. Phase 6 was checked against
Phases 1–5 and the raw evidence: all counts and classifications match (3 Confirmed — L1, L7, L10;
8 False positive; 2 Unconfirmed — L5, L6; `python phase6-compare/make_chart.py` passes all 6 checks).
L1 (OS command injection, WebSocket) was moved from Unconfirmed to Confirmed on 2026-12-01 after its
injection mechanism was reproduced at runtime in the deployment's PHP (`phase5-verify/raw/L1-cmdi-poc.txt`).

## 1. Final report – the main missing deliverable (assignment §10, §11)
The assignment requires **one PDF report** in the §11 template structure. It does not exist yet.
- [ ] Cover page: group member names and IDs (not found anywhere in the repo).
- [ ] 1 Executive Summary: app + version, technologies, LLM, SAST/DAST tools, findings per approach,
      number confirmed (3: L1, L7, L10), main conclusions, and a visualization (`phase6-compare/detection-overlap.png`).
- [ ] 2 Application Selection and Description: 2.1 overview, 2.2 technology stack table
      (PHP 8.3.16, Slim 4, MariaDB 10.11, Apache 2.4.62, Backbone/Handlebars, DOMPurify 2.5.6, LightnCandy fork),
      2.3 installation (`docker compose -f phase4-dast/compose.yaml -p hw1 up -d`), 2.4 the 5 components from the proposal.
- [ ] 3 Architecture and Attack Surface: reuse Phase 1 HTML/PDF as is.
- [ ] 4 LLM: config table, Exp A, Exp B, comparison, findings table (from `phase2-llm/`).
- [ ] 5 SAST: tool/config, results, findings table, analysis (from `phase3-sast/`).
- [ ] 6 DAST: tool/config, exploration, results, manual tests, findings table (from `phase4-dast/`).
- [ ] 7 Independent Verification: one block per finding in the template fields
      (Reported by / type / file and line / source / sink / data flow / controls / procedure / evidence /
      classification / impact / remediation) – content is in `phase5-verify/comparison.md` and `findings.csv`.
- [ ] 8 Comparison: `phase6-compare/comparison.md`.
- [ ] 9 Remediation: three findings are confirmed, so give fixes for them — L1 (build the access-check
      command as an argv array, not `str_replace` + `escapeshellarg`), L10 (HTML-encode record values before
      email/PDF output), L7 (`{{{title}}}` → `{{title}}`) — plus hardening recommendations (e.g. the L8 sanitizer).
- [ ] 10 Conclusions and Recommendations: most effective approach, LLM limitations, SAST/DAST contribution,
      what was missed, recommended workflow.
- [ ] 11 Appendices: exact prompts (`phase2-llm/prompts/shared.md`, `context-B.md`, file list), full LLM responses,
      SAST output, ZAP report, request/response logs (`phase5-verify/raw/*.txt`), source excerpts, screenshots,
      deployment/reproduction steps, commit hash `edc39c229c67cfe2198bed98a229a3719aeb01b2` (tag 9.0.0).
- [ ] State clearly which findings are tool output and which were independently verified.
- [ ] Top-level README with the submission index and reproduction instructions.

## 2. Decisions / actions for the team
- [ ] **Responsible disclosure (§1.1):** L1 is now confirmed (OS command injection, RCE as root when
      WebSocket is enabled) and should be reported privately to the EspoCRM maintainers before anything is
      published, along with L7/L10 (HTML injection) and the weak L8 sanitizer. Record in the report whether
      this was done. Keep the repository private until then.
- [ ] **Phase 7 / instructor (§9):** 3 confirmed (L1, L7, L10), so the "at least two confirmed" threshold is
      met and Phase 7 proceeds (fixes for L1/L7/L10). The earlier plan to move Phase 7 points to Phase 6 no
      longer applies; confirm with the instructor how Phase 7 should be submitted.

## 3. Open inconsistencies (left unchanged on purpose)
- [ ] Phase 1 says a GreenMail container was added; it was not used (deployment = `phase4-dast/compose.yaml`).
      Phase 1 also references `docker/docker-compose.yml`. Suggest explaining this in report §2.3 rather than editing Phase 1
      (the earlier Phase 1 edit was reverted in `39fe373`).
- [x] Phase 1 F9 vs Phase 5 L1 authentication wording reconciled (2026-12-01): Phase 1 F9 was the precise
      version, so Phase 5 L1 (B. Source) was fixed to match it — Sink 2 (`authToken`, `:414`) is reachable
      **before** authentication but safe (allow-list); Sink 1 (topicId, `:123`, the confirmed breakout) needs an
      authenticated client (connection bound to a user via `getUserIdByConnection`, `:110`). Phase 1 unchanged.
- [x] Phase 5 L1 now notes the `isTopicAllowed()` check in `onSubscribe` (`Pusher.php:103`, `:279-284`):
      it checks only the first dot-separated segment, so it is not a control against the L1 payload (added in the
      L1 classification on 2026-12-01).
- [ ] `phase4-dast/todo` is a leftover working file (its open items are done). Remove it or exclude it from the submission.

## 4. Changes made in this round (for review)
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
