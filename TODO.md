# What is left to do (written 2026-11-30)

Status: Phases 0–6 are in the repository and consistent with each other. Phase 6 was checked against
Phases 1–5 and the raw evidence: all counts and classifications match (0 Confirmed, 7 False positive,
6 Unconfirmed; `python phase6-compare/make_chart.py` passes all 6 checks).

## 1. Final report – the main missing deliverable (assignment §10, §11)
The assignment requires **one PDF report** in the §11 template structure. It does not exist yet.
- [ ] Cover page: group member names and IDs (not found anywhere in the repo).
- [ ] 1 Executive Summary: app + version, technologies, LLM, SAST/DAST tools, findings per approach,
      number confirmed (0), main conclusions, and a visualization (`phase6-compare/detection-overlap.png`).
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
- [ ] 9 Remediation: state that nothing was confirmed, so no fix is claimed; list hardening recommendations only.
- [ ] 10 Conclusions and Recommendations: most effective approach, LLM limitations, SAST/DAST contribution,
      what was missed, recommended workflow.
- [ ] 11 Appendices: exact prompts (`phase2-llm/prompts/shared.md`, `context-B.md`, file list), full LLM responses,
      SAST output, ZAP report, request/response logs (`phase5-verify/raw/*.txt`), source excerpts, screenshots,
      deployment/reproduction steps, commit hash `edc39c229c67cfe2198bed98a229a3719aeb01b2` (tag 9.0.0).
- [ ] State clearly which findings are tool output and which were independently verified.
- [ ] Top-level README with the submission index and reproduction instructions.

## 2. Decisions / actions for the team
- [ ] **Responsible disclosure (§1.1):** nothing is confirmed, but L1 (Unconfirmed, critical if real) and the weak
      L8 sanitizer should be reported privately to the EspoCRM maintainers before anything is published.
      Record in the report whether this was done. Keep the repository private until then.
- [ ] **Phase 7 / instructor (§9):** 0 confirmed, so Phase 7 points move to Phase 6; the assignment says to discuss
      this with the instructor. Record whether that happened.

## 3. Open inconsistencies (left unchanged on purpose)
- [ ] Phase 1 says a GreenMail container was added; it was not used (deployment = `phase4-dast/compose.yaml`).
      Phase 1 also references `docker/docker-compose.yml`. Suggest explaining this in report §2.3 rather than editing Phase 1
      (the earlier Phase 1 edit was reverted in `39fe373`).
- [ ] Phase 1 F9 says the `authToken` sink (`Pusher.php:414`) is reachable before authentication; Phase 5 L1 says both
      inputs need an authenticated client. Pick one wording.
- [ ] Phase 5 L1 does not mention the `isTopicAllowed()` check in `onSubscribe` (`Pusher.php:103`, `:279-284`).
      Both LLM responses note it checks only the first dot-separated segment. Add one line to the L1 controls (D).
- [ ] `phase4-dast/todo` is a leftover working file (its open items are done). Remove it or exclude it from the submission.

## 4. Changes made in this round (for review)
- Phase 6: "about 96%" corrected to 469 of 480 locations (98%); added that the only taint rule
  (`espo-request-to-shell`) returned 0 hits; noted that ZAP's "CSP Header Not Set" covers only JSON/sitemap responses.
- Phase 4: ZAP SQLi instances listed as in the report (`after`, `maxSize` x2, `offset` on `/api/v1/Stream`;
  `orderBy` on `/api/v1/User/{id}/stream`; no `order`); "reached by DAST" made 4 everywhere (L4, L8, L9, L12);
  SAST column for D1–D4 in `findings.csv` corrected (S6/S5 do flag D3/D4 sinks).
- Phase 3: `findings.csv` initial assessments use the three standard labels and match `sast-results-table.csv`;
  audit-noise count 483 -> 481 (2 js-audit hits are S7).
