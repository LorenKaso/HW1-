# Phase 3 — SAST (custom Semgrep rules) vs the Phase 2 LLM findings

**Tool:** Semgrep Community Edition 1.186.0, Docker image pinned by digest (see `sast-config.md`).
**Rules:** 7 custom rules in `custom-rules/`, tailored to EspoCRM's own sources and sinks.
**Target:** EspoCRM 9.0.0, commit edc39c2 — the same code the LLM analysed in Phase 2.
**Scan:** 4,143 files scanned, 499 findings. Raw output in `raw-custom/`; triaged findings in `findings.csv`.

## 1. Measurements

| Measure | SAST (custom) | LLM (Phase 2) |
|---|---|---|
| Code analysed | whole repo, 4,143 files | 32 selected files |
| Raw results | 499 | 12 (L1–L12) |
| In-scope findings after triage |  7 (S1–S7) | 12 |
| Audit-rule hits not taken forward | 481 (416 tpl-audit + 65 of the 67 js-audit; the other 2 are S7) | — |
| Phase 2 findings also surfaced | 8 of 12 (L1, L5, L6, L7, L8, L10, L11, L12) | — |
| Not surfaced | L2, L3, L4 (SQL), L9 (reflected) — by design | — |

## 2. Coverage of the Phase 2 findings

| L | Type | SAST finding / rule | Surfaced | Note |
|---|---|---|---|---|
| L1 | OS command | S1 (php-dangerous-exec) | yes (ERROR) | |
| L2 | SQL injection | — | no | SQL built in the ORM with quote(); no custom SQL rule (§4) |
| L3 | SQL / ORM | — | no | same as L2 |
| L4 | SQL full-text | — | no | same as L2 |
| L5 | SSTI | S2 (lightncandy) | yes (ERROR) | |
| L6 | HTML injection (email) | S3 (email-html) | yes (ERROR) | |
| L7 | DOM-based XSS | S4 (triple-stash-targeted) | yes (ERROR) | |
| L8 | Stored XSS | S6 + js-dom-xss | yes (ERROR + WARNING) | |
| L9 | Reflected XSS | — | no | str_replace sink, not ruled (§4) |
| L10 | HTML injection (email) | S3 (email-html) | yes (ERROR) | |
| L11 | Stored XSS | S7 (js-dom-xss) | yes (WARNING) |  body.js / wysiwyg.js — low-confidence audit hit |
| L12 | Stored XSS | S5 (triple-stash-targeted) | yes (ERROR) | |

**Overlap for Phase 5:** L1, L5, L6, L7, L8, L10, L11, L12 are reported by **both** SAST and the LLM — these are the candidates that get full verification in Phase 5.

## 3. The SAST findings (S1–S7)

Full details (file, line, code, rule, assessment, rationale) are in `findings.csv`; the strict
5.3 table is in `sast-results-table.csv`. Summary of all seven:
S1 OS command (L1), S2 SSTI (L5), S3 email HTML injection (L6, L10), S4 DOM XSS (L7),
S5 stored XSS in a text field (L12), S6 stored XSS in a wysiwyg field (L8),
S7 stored XSS via JS DOM insertion (L11, low-confidence audit hit).

### Most important findings

Chosen by severity × reachability × whether a real control is missing — i.e. which candidates
most deserve verification in Phase 5. All remain candidates until then.

**S3 — HTML injection in notification emails.** `Processor.php:326, 492, 797` (L6, L10). The only
finding reachable with **no account**: an inbound email is turned into notification-email HTML on
the server via `Markdown::defaultTransform()` (raw HTML passes through) and `nl2br()` (no escaping).
The browser view uses DOMPurify, but this server-side path does not. Impact: HTML, links, forms and
spoofed content reach every follower's inbox (scripts usually blocked by mail clients).
**Potentially valid** — Phase 5: send HTML via inbound email and inspect the notification in MailHog.

**S1 — OS command injection in the WebSocket daemon.** `Pusher.php:123, 414` (L1). The only path
from remote input to `shell_exec`, so the highest-impact finding (command execution). It is gated:
the daemon is off by default, the token passes a `[a-zA-Z0-9-]` allow-list, topic params use
`escapeshellarg`, and a leading `-` leaves `getArgument(0)` empty. **Needs investigation** — enable
the daemon in Phase 5 and trace command.php's argv.

**S5 — Stored XSS in a stream post.** `text/detail.tpl:6` (L12). Reachable by **any logged-in user**
and shown to every follower of the record, so the blast radius is large. The value is sanitized with
DOMPurify, but the HTML is modified **after** sanitization (mailto regex rewrite, DOM re-serialization),
which can reintroduce markup. **Needs investigation** — Phase 5 must show a post-sanitization mutation.

### Dismissed ERROR hits

The scan produced 16 ERROR-level hits. Nine became S1–S6 (S1 = 2 hits, S2 = 1, S3 = 3, S4–S6 = 1 each).
The other seven were examined and not taken forward as findings. The reasons below are our reading of
the code, not a verified classification.

| Location | Rule | Why not taken forward |
|---|---|---|
| `Core/Console/Commands/Upgrade.php:366` | php-dangerous-exec-nonliteral | command built from a command-line argument; not reachable over HTTP in this reading |
| `Core/Console/Commands/Upgrade.php:504` | php-dangerous-exec-nonliteral | `shell_exec("echo test")`: a fixed string, so a rule mismatch |
| `Core/Formula/Functions/ExtGroup/MarkdownGroup/TransformType.php:55` | php-email-html-injection | formula function; formulas are written by admins, but the argument can be record data |
| `Core/Htmlizer/Htmlizer.php:206` | php-email-html-injection | `nl2br` on every string value in `Htmlizer::format()`; a possible HTML-injection candidate for PDF output |
| `Tools/EmailTemplate/Formatter.php:127` | php-email-html-injection | same class as S3 (record values into email HTML); later analysed in Phase 5 under L10 |
| `client/res/templates/admin/template-manager/edit.tpl:19, 25` | handlebars-triple-stash-targeted | inserts child field views, not the URL value that L7 concerns (S4 is `edit.tpl:2`) |

## 4. Limitations

- **A match is a candidate, not a vulnerability.** 499 raw matches → 7 in-scope findings
  after triage (S1–S6 from the 16 ERROR hits; S7 from the WARNING js-audit). Two audit rules
  (tpl-audit 416, js 67) produce 483 of the matches. Exploitability is decided in Phase 5.
- **SQL not covered (L2–L4).** EspoCRM never concatenates request input into SQL strings;
  all SQL is built in the ORM query composer with PDO::quote(). A request→SQL taint rule has
  no source, so none was written.
- **Reflected XSS not covered (L9).** The value is inserted with str_replace, not a recognised
  sink; too generic to rule on without heavy false positives.
- **Zero matches on a rule is not zero vulnerabilities** — it reflects what these rules can see.