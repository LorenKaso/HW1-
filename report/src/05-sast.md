# 5. SAST-Based Vulnerability Discovery {#s5}

<div class="box key"><p><span class="tag t-tool">TOOL OUTPUT</span> This section lists the rule matches and our triage of them. A match is a candidate, not a vulnerability; the verdicts are in §7. All Phase 3 material is in <code>phase3-sast/</code>.</p></div>

## 5.1 Tool and Configuration {#s5-1}

| Item | Value |
|---|---|
| SAST tool | **Semgrep Community Edition 1.186.0** (open source, LGPL-2.1) |
| Why this tool | EspoCRM is PHP plus JavaScript. Bandit covers only Python. CodeQL does not support PHP. SonarQube Community has no taint analysis for this stack. Semgrep CE covers both languages and supports custom rules written in YAML. |
| How it was run | Docker image `semgrep/semgrep`, pinned by digest `sha256:6e1b0434…c8f1`, started by `phase3-sast/run_semgrep_custom.sh` (Appendix C.1). The script first checks that the checkout is at `edc39c2`. |
| Rules | **7 custom rules**, written for EspoCRM's own sources and sinks (`phase3-sast/custom-rules/`, Appendix C.2) |
| Flags | `--config phase3-sast/custom-rules --metrics=off --exclude tests --exclude client/lib`, with JSON, SARIF and text output |
| Target | `espocrm/` at commit `edc39c2` (tag 9.0.0). The working tree was checked to be clean before the run. |
| Taint sources | EspoCRM's own `Request` getters (`getQueryParam`, `getParsedBody`, `getRouteParam`, `getHeader`). EspoCRM does not read PHP superglobals in this code, so they are not the source. |
| Templates | The Handlebars `.tpl` files are scanned by two generic (regex) rules for the raw `{{{…}}}` output. |
| Raw output | `raw-custom/semgrep-custom.json`, `.sarif`, `.txt`, and the console log `semgrep-console.txt` |

**Rules used.** A general registry run (`--config=auto`) was also tried during exploration. Its results (path and SSRF patterns) are outside the injection and XSS scope and are not counted. Phase 3 counts only the custom rules below.

| Rule id | Lang | Severity | Detects | Aimed at |
|---|---|---|---|---|
| `espo-request-to-shell` | PHP | ERROR | **Taint:** a Request getter flowing into an exec-family sink | L1 |
| `php-dangerous-exec-nonliteral` | PHP | ERROR | `shell_exec` / `exec` / `system` / `passthru` / `proc_open` / `popen` with a non-literal argument | L1 |
| `lightncandy-compile-nonliteral` | PHP | ERROR | `LightnCandy::compile()` on a non-literal template (SSTI) | L5 |
| `php-email-html-injection` | PHP | ERROR | stored content placed into email HTML through `Markdown::defaultTransform` or `nl2br` | L6, L10 |
| `handlebars-triple-stash-targeted` | generic | ERROR | `{{{…}}}` in the three templates that carry user data | L7, L8, L12 |
| `js-dom-xss-sink` | JS | WARNING | `innerHTML`, `.html()`, `document.write`, `insertAdjacentHTML` with a non-literal value | L8, L11, L12 |
| `handlebars-triple-stash-audit` | generic | INFO | every `{{{…}}}` (a broad audit) | – |

## 5.2 Results {#s5-2}

**Scan summary.** Semgrep found 8,238 files tracked by git and scanned 4,143 of them; about 100% of the lines parsed. The scan produced **499 findings: 16 ERROR, 67 WARNING and 416 INFO**. The console output, verbatim:

@@pre phase3-sast/raw-custom/semgrep-console.txt

**Hits per rule** (from `phase7-remediation/sast-retest/retest-summary.txt`, whose "before" run reproduces the Phase 3 scan exactly):

| Rule | Hits | What happened to them |
|---|---|---|
| `handlebars-triple-stash-audit` | 416 | Audit noise. Almost all are child-view placeholders such as `{{{record}}}`. Not taken forward. |
| `js-dom-xss-sink` | 67 | 2 became **S7**. The other 65 were not taken forward (a broad, low-confidence audit rule; mostly false positives). |
| `php-email-html-injection` | 6 | 3 became **S3**. 3 were dismissed (see §5.4). |
| `handlebars-triple-stash-targeted` | 5 | 3 became **S4, S5, S6**. 2 (`edit.tpl:19, :25`) insert child views, not user data. |
| `php-dangerous-exec-nonliteral` | 4 | 2 became **S1**. 2 are CLI-only or a fixed string. |
| `lightncandy-compile-nonliteral` | 1 | **S2** |
| `espo-request-to-shell` (taint) | **0** | The only data-flow rule found nothing (see §5.4). |
| **Total** | **499** | 7 findings (S1–S7) at 11 locations |

**All 16 ERROR-level hits**, the complete high-severity output. Every hit of every rule is listed in Appendix C.4.

@@semgrep-errors

## 5.3 Findings Table {#s5-3}

These are the in-scope findings after triage (`phase3-sast/sast-results-table.csv`). The *initial assessment* is our Phase 3 triage, not a verdict.

@@csv phase3-sast/sast-results-table.csv | finding_id:ID | vulnerability_type:Vulnerability type | file_and_line:File and line | tool_and_rule:Rule | source:Source | sink:Sink | tool_explanation:Tool explanation | initial_assessment:Initial assessment

## 5.4 Analysis {#s5-4}

**Most important findings** (ranked by severity × reachability × whether a real control is missing):

- **S3: HTML injection in notification emails** (`Tools/EmailNotification/Processor.php:326, 492, 797`; mapped to L6 and L10). Stream posts and inbound-email notes are turned into email HTML on the server by `Markdown::defaultTransform()`, which passes raw HTML through, and by `nl2br()`, which does not escape. The browser view sanitizes with DOMPurify, but this server-side path does not. Initial assessment: **Potentially valid.** The same class of bug was later confirmed as **L10** (§7).
- **S1: OS command execution in the WebSocket daemon** (`Pusher.php:123, :414`; L1). This is the only path from remote input to `shell_exec`. Several things stand in the way: the daemon is off by default, the token passes a `[a-zA-Z0-9-]` allow-list, and topic parameters are wrapped with `escapeshellarg`. The rule flags the sink but says nothing about the **quoting-order** flaw that made `:123` exploitable. Initial assessment: **Needs investigation.** It was later **Confirmed** (L1).
- **S5: stored XSS in stream posts** (`text/detail.tpl:6`; L12). Any logged-in user can write a post, and every follower of the record sees it. The value is sanitized by DOMPurify, but it is then modified (link rewriting and a DOM re-parse), so mutation XSS had to be ruled out.

**Dismissed ERROR hits.** Seven ERROR hits were examined and not taken forward. The reasons are our reading of the code, not a verified classification:

- `Upgrade.php:366`: a CLI command, not reachable over HTTP.
- `Upgrade.php:504`: `shell_exec("echo test")`, a fixed string, so a rule mismatch.
- `MarkdownGroup/TransformType.php:55`: a formula function written by admins.
- `Htmlizer.php:206`: `nl2br` in `format()`, a possible HTML-injection candidate for PDF output.
- `Formatter.php:127`: the same class as S3. It was analysed later under L10 and turned out to be the **confirmed** line.
- `edit.tpl:19` and `:25`: child-view placeholders.

**Quality and limitations:**

- **High noise, low precision.** Of 499 raw hits at 480 distinct locations, 469 locations (98%) did not become one of S1–S7. The two audit rules produce 483 of the 499 hits, and 481 of those were not taken forward. Most of the triage effort went into dismissing noise.
- **Pattern matching without data flow.** The only taint rule (`espo-request-to-shell`) returned **0** hits, so every SAST result came from a pattern rule. L1's input arrives as a WebSocket WAMP message, not through a `Request` getter, so even a correct taint rule could not see the one path Phase 5 found most dangerous.
- **Blind to the controls that decide exploitability.** SAST sees the sink (`{{{…}}}`, `shell_exec`, `nl2br`), but not DOMPurify, the allow-lists, the CSP, or the quoting order. This is why S5, S6 and S7 turned out to be false positives (§7), and why the L10 fix is still flagged by the same rule after patching (§9).
- **No SQL coverage, by design.** EspoCRM never concatenates request input into SQL strings. All SQL is built inside the ORM's query composer, with `PDO::quote()` for values and allow-lists for identifiers, so a request-to-SQL taint rule has no realistic source-to-sink path to match. L2–L4 and D1 were therefore not covered. Reflected XSS (L9) uses `str_replace` into a page template, which is too generic to write a rule for without heavy noise.
- **A rule with zero matches does not prove there is no vulnerability.** It only shows what the rule can see.

**Comparison with the LLM findings (Phase 2).**

| LLM finding | Type | SAST finding | Surfaced by SAST? |
|---|---|---|---|
| L1 | OS command | S1 | Yes (ERROR) |
| L2, L3, L4 | SQL injection | – | No: no SQL rule (see above) |
| L5 | SSTI | S2 | Yes (ERROR) |
| L6, L10 | HTML injection (email) | S3 | Yes (ERROR), matched by vulnerability class: S3's lines are in the notification-email processor |
| L7 | DOM XSS / HTML injection | S4 | Yes (ERROR) |
| L8 | Stored XSS | S6 | Yes. S6 points at the DOMPurify display sink. The weak-sanitizer sink itself was only an audit WARNING (`wysiwyg.js:614`). |
| L9 | Reflected XSS | – | No (`str_replace` sink) |
| L11 | Stored XSS (iframe) | S7 | Yes (WARNING, low confidence) |
| L12 | Stored XSS (stream) | S5 | Yes (ERROR) |

SAST surfaced **8 of the 12** LLM candidates. These eight overlaps are the set that §7.1 requires to be fully verified, together with the LLM + DAST overlaps. The custom rules were written *after* Phase 2, so the overlap partly reflects that design choice; this is discussed in §8.
