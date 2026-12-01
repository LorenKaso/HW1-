# HW1 — LLM-Assisted Detection and Verification of Injection and XSS Vulnerabilities

Target application: **EspoCRM 9.0.0** (open-source CRM, PHP), commit
`edc39c229c67cfe2198bed98a229a3719aeb01b2` (tag `9.0.0`). The full EspoCRM source is vendored in
[`espocrm/`](espocrm/) for reference; all analysis of it lives in the `phaseN-*` folders.

This repository holds the per-phase working material (evidence, scripts, tables). The single PDF report
required by the assignment (§10/§11) is **[`report/Final_Report.pdf`](report/Final_Report.pdf)**, built from
these folders by `python report/build_report.py` — see **Status** below.

## Headline result

13 unique findings across the three approaches, after full independent verification (Phase 5):

| Classification | Count | Findings |
|---|---|---|
| **Confirmed** | 3 | **L1** OS command injection (WebSocket, RCE as root), **L7** HTML injection (admin template-manager title), **L10** HTML injection (outgoing email) |
| False positive | 8 | L2, L3, L4, L8, L9, L11, L12, D1 |
| Unconfirmed | 2 | L5 (SSTI), L6 (HTML injection in Htmlizer helpers) |

L7 and L10 are HTML/content injection, not XSS (their output contexts — a CSP-protected admin DOM and a
mail client — do not execute script). **L1** is the one code-execution bug: its injection mechanism was
reproduced at runtime in the deployment's own PHP 8.3.16 (`id` → `uid=0(root)`; the official image runs the
WebSocket daemon as root); exploitation requires the optional WebSocket feature to be enabled, and the full
network path (daemon + authenticated subscribe) was not driven. All three confirmed findings are fixed in
Phase 7 ([`phase7-remediation/`](phase7-remediation/)). Evidence: [`phase5-verify/raw/L1-cmdi-poc.txt`](phase5-verify/raw/L1-cmdi-poc.txt) and the
harness [`L1-cmdi-poc.php`](phase5-verify/raw/L1-cmdi-poc.php).

## Tool output vs. independently verified

The assignment distinguishes raw tool output from verified findings. In this repository:

- **Phases 2–4 are raw approach output** (plus each approach's own triage): the LLM candidates
  (`phase2-llm/`), the custom-rule SAST hits S1–S7 (`phase3-sast/`), and the ZAP alerts + manual tests
  D1–D6 (`phase4-dast/`). None of these is a confirmed vulnerability on its own.
- **Phase 5 is the only source of a final classification.** Every *Confirmed / False positive /
  Unconfirmed* verdict rests on a control identified in the real deployed code or exercised at runtime
  (browser, mail capture, SQL query log, or — for L1 — the actual command-build logic in real PHP). The
  machine-readable verdicts are in [`phase5-verify/findings.csv`](phase5-verify/findings.csv).
- **Phase 6 compares the approaches** and never introduces a new verdict; its `make_chart.py` fails if its
  matrix disagrees with `phase5-verify/findings.csv`.

## Phases (submission index)

| Phase | Folder | Contents |
|---|---|---|
| 0 Proposal | [`phase0-proposal/`](phase0-proposal/) | Application-selection proposal (PDF). |
| 1 Recon / attack surface | [`phase1-recon/`](phase1-recon/) | Architecture & attack-surface write-up (HTML + PDF), `notes.md`. Ten candidate data-flows F1–F10. |
| 2 LLM | [`phase2-llm/`](phase2-llm/) | Prompts, both experiment runs (A limited / B extended), responses, citation/snippet checkers, `findings.csv`. See its own [README](phase2-llm/README.md). |
| 3 SAST | [`phase3-sast/`](phase3-sast/) | Custom Semgrep rules, run script, raw output, results table, `findings.csv`. |
| 4 DAST | [`phase4-dast/`](phase4-dast/) | ZAP config, `compose.yaml` deployment, manual tests, raw report/screenshots, `findings.csv`. |
| 5 Verification | [`phase5-verify/`](phase5-verify/) | Per-finding §7.1 verification, runtime evidence (`raw/`), `findings.csv`, environment (`verify-config.md`). **Authoritative verdicts.** |
| 6 Comparison | [`phase6-compare/`](phase6-compare/) | Cross-approach matrix, discussion (§8), chart generator and `detection-overlap.png`. |
| 7 Remediation | [`phase7-remediation/`](phase7-remediation/) | Fixes for the three confirmed findings (L1, L7, L10): `remediation.md` (§9 steps 1–8 per finding), `espocrm-remediation.patch`, and the Semgrep re-run on the patched code (`sast-retest/`). After-fix runtime evidence is in `phase5-verify/raw/*-fix-after.*`. |
| Final report | [`report/`](report/) | `Final_Report.pdf` (and `.html`) in the §11 template structure, with appendices (prompts, responses, SAST/DAST output, request/response logs, source excerpts, screenshots, reproduction, patch) and a template-compliance checklist (Appendix J). Text in `src/*.md`; `build_report.py` generates the tables from the phase CSVs and reads source excerpts from the pinned commit. Needs Chrome or Edge and `pypdf`. |

## Tools and configuration

| Approach | Tool | Configuration |
|---|---|---|
| LLM | Claude Opus 5.5 | Two runs: **A** (limited — attached code only), **B** (extended — with architecture context). See `phase2-llm/llm-config.md`. |
| SAST | Semgrep 1.186.0 | Custom EspoCRM-specific rules (S1–S7). See `phase3-sast/sast-config.md`. |
| DAST | OWASP ZAP 2.17.0 | Authenticated as admin against the local deployment. See `phase4-dast/dast-config.md`. |

Technology stack of the target: PHP 8.3.16, Slim 4, MariaDB 10.11, Apache 2.4.62, Backbone/Handlebars
front end, DOMPurify 2.5.6, a LightnCandy fork for server-side Handlebars.

## Reproduction

**Deploy the target** (HTTP only, bound to localhost):

```bash
docker compose -f phase4-dast/compose.yaml -p hw1 up -d
# http://localhost:8080  — EspoCRM; admin credentials are set in phase4-dast/compose.yaml
# http://localhost:8025  — MailHog web UI (lab outbound mail sink)
```

The stack is MariaDB, EspoCRM, and **MailHog** (`mailhog/mailhog:v1.0.1`). MailHog is the outbound mail
sink used for the L10 email test (Phase 5) and the L10 after-fix check (Phase 7). Its SMTP port 1025 is
reachable only on the compose network. To reproduce L10, point EspoCRM's outbound SMTP at `mailhog:1025`
(no auth, no TLS) as described in
[`phase5-verify/verify-config.md`](phase5-verify/verify-config.md) ("Mail sink setup for L10"), then send
the test email and open it in the MailHog UI. No inbound mail server is part of the lab (L11 was verified
with an API probe instead).

**Regenerate the Phase 6 comparison chart and run its consistency checks** (fails if the matrix disagrees
with Phase 5):

```bash
python -I phase6-compare/make_chart.py
```

**Reproduce the L1 runtime proof** (runs the exact command-build logic in the deployment's PHP; harmless —
the `php command.php` prefix is stubbed to `true`):

```bash
docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t \
  espocrm/espocrm:9.0.0-apache /t/L1-cmdi-poc.php
```

**Apply the Phase 7 fixes and re-run the L1 after-fix check** (the patch applies cleanly to tag 9.0.0):

```bash
git -C espocrm apply --check ../phase7-remediation/espocrm-remediation.patch
docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t \
  espocrm/espocrm:9.0.0-apache /t/L1-fix-after.php
```

Other phases are reproduced from the scripts in their folders (`phase2-llm/build_prompts.sh`,
`phase3-sast/run_semgrep_custom.sh`). Some Phase 5 verification scripts ran from a scratch workspace and
are not retained; the evidence they produced is in `phase5-verify/raw/` (see `verify-config.md`).

## Status

- Phases 0–7 are complete and mutually consistent (`python phase6-compare/make_chart.py` passes all 6
  checks). With three confirmed findings, the "at least two confirmed" threshold (§9/§12) is met, and
  Phase 7 fixes L1, L7 and L10.
- The final report (§10/§11) is built: [`report/Final_Report.pdf`](report/Final_Report.pdf) (2026-12-02).
- **Still open:** the team
  decisions tracked in [`TODO.md`](TODO.md) (confirming the Phase 7 submission form with the instructor).
  The team decided (2026-12-02) not to contact the EspoCRM maintainers before submission, and the report
  has no disclosure section.
