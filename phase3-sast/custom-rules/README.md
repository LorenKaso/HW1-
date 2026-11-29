# custom-rules/ — Semgrep custom rules (Phase 3 SAST)

Tailored rules for EspoCRM's own sources and sinks (Request getters, LightnCandy,
server-side email HTML, DOM insertion, Handlebars {{{...}}}).

**Run:** `bash phase3-sast/run_semgrep_custom.sh` — output in `raw-custom/`.

**Note:** a match is a *candidate*, not a confirmed vulnerability. Severity and confidence
only rank candidates; exploitability is decided in triage (findings.csv) and Phase 5.

## Rules

| Rule id | Lang | Severity | Confidence | Detects | LLM |
|---|---|---|---|---|---|
| espo-request-to-shell | php | ERROR | HIGH | taint: Request getter → exec sink | L1 |
| php-dangerous-exec-nonliteral | php | ERROR | MEDIUM | exec-family call with a non-literal argument | L1 |
| lightncandy-compile-nonliteral | php | ERROR | MEDIUM | LightnCandy::compile() on a non-literal template (SSTI) | L5 |
| php-email-html-injection | php | ERROR | MEDIUM | stored content into email HTML (Markdown::defaultTransform / nl2br) | L6, L10 |
| handlebars-triple-stash-targeted | generic | ERROR | MEDIUM | {{{...}}} in the 3 user-data templates | L7, L8, L12 |
| js-dom-xss-sink | js | WARNING | LOW | innerHTML / .html() / document.write / insertAdjacentHTML | L8, L11, L12 |
| handlebars-triple-stash-audit | generic | INFO | LOW | every {{{...}}} (broad audit) | — |