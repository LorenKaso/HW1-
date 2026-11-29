# SAST configuration (Phase 3)

Configuration of the Semgrep scan with custom, EspoCRM-tailored rules.

| Item | Value |
|---|---|
| SAST tool | Semgrep Community Edition |
| Why Semgrep | EspoCRM is PHP + JavaScript. Bandit is Python-only; CodeQL does not support PHP; SonarQube Community has no taint analysis. Semgrep CE covers both languages and supports custom rules in YAML. |
| Version | 1.186.0 |
| How it was run | Docker image `semgrep/semgrep`, pinned by digest in `run_semgrep_custom.sh` |
| Image digest | sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1 |
| Host | Windows, Docker Desktop, Git Bash |
| Rules | 7 custom rules in `custom-rules/` (see `custom-rules/README.md`): PHP exec taint + audit, LightnCandy SSTI, email HTML injection; JS DOM-XSS; Handlebars triple-stash (targeted + audit) |
| Config flag | `--config custom-rules` (loads all .yaml in the folder) |
| Excluded paths | `tests`, `client/lib` |
| Other flags | `--metrics=off` |
| Target | `espocrm` at commit edc39c229c67cfe2198bed98a229a3719aeb01b2 (tag 9.0.0) |
| Target check | `git -C espocrm rev-parse HEAD` = edc39c2…, `git -C espocrm describe --tags` = 9.0.0 |
| Working tree check | `git -C espocrm status --short` empty before the run |
| Scan summary | 8,238 files tracked by git; 4,143 scanned; parsed lines ~100%; 499 findings |
| Severity split | ERROR 16, WARNING 67, INFO 416 |
| Taint source (custom) | EspoCRM Request getters (`getQueryParam`, `getParsedBody`, `getRouteParam`, `getHeader`) — not PHP superglobals |
| Handlebars templates | The `.tpl` files are scanned directly by the two generic (regex) triple-stash rules, so `{{{...}}}` is analysed |
| Raw output saved as | `raw-custom/semgrep-custom.json`, `raw-custom/semgrep-custom.sarif`, `raw-custom/semgrep-custom.txt` |

## How the scan was run (to reproduce)
1. Check out EspoCRM at the pinned commit in `HW1/espocrm`; confirm `git -C espocrm status --short` is empty.
2. Start Docker Desktop.
3. From the `HW1` folder, in Git Bash: `bash phase3-sast/run_semgrep_custom.sh`.
   The script checks the commit, runs the pinned Semgrep image with `--config phase3-sast/custom-rules`, and writes the three output files to `raw-custom/`.
4. Triage: filter ERROR-severity candidates and map to Phase 2 (see `findings.csv` and `comparison.md`).