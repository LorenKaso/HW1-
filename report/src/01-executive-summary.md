# 1. Executive Summary {#s1}

## 1.1 Scope and setup {#s1-1}

| Item | Value |
|---|---|
| Application | **EspoCRM 9.0.0**, an open-source CRM. Tag `9.0.0`, commit `edc39c229c67cfe2198bed98a229a3719aeb01b2` (2025-01-19). Run locally from the official image `espocrm/espocrm:9.0.0-apache`. |
| Main technologies | PHP 8.3.16 with a Slim 4 JSON REST API and EspoCRM's own ORM over MariaDB 10.11, served by Apache 2.4.62. Single-page client built with Backbone and Handlebars, using DOMPurify 2.5.6 to sanitize HTML. Server-side email and PDF templates use a fork of LightnCandy (Handlebars for PHP). |
| LLM | **Claude Opus 5.5** (Anthropic, claude.ai web, effort *medium*), run on 2026-11-26. Two experiments on the same 32 source files: **A** with limited context and **B** with the Phase 1 architecture and data-flow context added. |
| SAST | **Semgrep Community Edition 1.186.0** with 7 custom rules written for EspoCRM's own sources and sinks. |
| DAST | **OWASP ZAP 2.17.0**, authenticated as admin: spider, AJAX spider, passive and active scan. Supported by **manual testing** in ZAP's request editor and in a real browser. |
| Scope | Injection (SQL, OS command, server-side template, HTML) and XSS (reflected, stored, DOM-based) only, as required by §1.3 of the assignment. |

## 1.2 Results at a glance {#s1-2}

<div class="tiles">
<div class="tile"><div class="n">13</div><div class="l">unique findings after consolidating all three approaches</div></div>
<div class="tile conf"><div class="n">3</div><div class="l">Confirmed (L1, L7, L10)</div></div>
<div class="tile fp"><div class="n">8</div><div class="l">False positive (each one rests on a control we verified)</div></div>
<div class="tile unc"><div class="n">2</div><div class="l">Unconfirmed (L5, L6)</div></div>
</div>

**Number of findings reported by each approach.** The rows show how each approach's output narrowed down: first its raw output, then its own triage, then the final verdicts from §7.

| | LLM (Claude Opus 5.5) | SAST (Semgrep, custom rules) | DAST (ZAP + manual) |
|---|---|---|---|
| Raw output | Exp. A: 9 findings · Exp. B: 12 findings | 499 rule hits (16 ERROR, 67 WARNING, 416 INFO) | 25 ZAP alert types. One is in scope: SQL injection, with 5 instances. Plus 4 manual tests. |
| After the approach's own triage | 12 unique candidates (L1–L12) | 7 findings (S1–S7) | 6 findings (D1–D6) |
| Rows in the consolidated set of 13 | 12 | 8 | 5 |
| Confirmed | 3 | 3 | 0 |
| False positive | 7 | 3 | 5 |
| Unconfirmed | 2 | 2 | 0 |

@@img phase6-compare/detection-overlap.png | **Figure 1.1** – Left: the final classification of every finding each approach reported. Right: which approaches reported each of the 13 unique findings. | 100%

## 1.3 Confirmed vulnerabilities {#s1-3}

| ID | Type | Location (commit edc39c2) | Who can exploit it | Impact | Severity (our assessment) | Fixed (§9) |
|---|---|---|---|---|---|---|
| **L1** | <span class="tag t-os">OS command injection</span> (CWE-78) | `Core/WebSocket/Pusher.php`: the command is built at `:262-270` and `shell_exec` runs it at `:123` | Any authenticated user, on an instance with the optional WebSocket feature enabled | Arbitrary OS command execution. The official Docker image runs the daemon as **root**. | **Critical** (only when WebSocket is enabled) | Yes |
| **L10** | <span class="tag t-tpl">HTML injection</span> in outgoing email | `Tools/EmailTemplate/Formatter.php:127, :176` and `Processor.php:287` | Any user who can edit a free-text field of a record that an email template uses | The CRM sends attacker-written HTML (links, images, fake content) from the organisation's own address. Mail clients do not run script. | **Medium** | Yes |
| **L7** | <span class="tag t-dom">HTML injection</span> (reflected through the URL fragment) | `admin/template-manager/edit.tpl:2` (`{{{title}}}`) | Anyone who gets an admin to open a crafted link | Content spoofing in the admin's page header. No script runs: the router strips `=`, and the CSP blocks inline script. | **Low** | Yes |

**No XSS with script execution was confirmed.** L7 and L10 are HTML (content) injection. Their output contexts do not run attacker script: L7 renders in an admin page protected by a strict CSP, and L10 renders in a mail client.

## 1.4 Main conclusions {#s1-4}

1. **One real code-execution bug: L1.** Both LLM runs explained the mechanism. Each topic parameter is quoted with `escapeshellarg`, but the placeholders are then replaced one after another (`str_replace`) over the whole command. A later replacement can therefore rewrite text inside an earlier quoted value and break its quoting. SAST flagged the `shell_exec` sink but could not say why it was dangerous. DAST could not reach it. We confirmed it by running the exact vulnerable code, with the shipped metadata, in the deployment's own PHP. The injected `id` ran and printed `uid=0(root)`.
2. **The XSS defences held on every path we tested.** All stored, reflected and DOM XSS candidates were stopped. DOMPurify 2.5.6 and Handlebars escaping stopped L11 and L12, a CSP without `'unsafe-inline'` stopped L8, and a hash check plus JSON escaping stopped L9. Two weaknesses remain. The HTML-injection sinks L7 and L10 are now fixed. The regex sanitizer behind L8 is bypassable (5 of 10 test vectors ran once the CSP was switched off), and only the CSP stops it. An administrator can disable the CSP.
3. **We found no SQL injection.** All four SQL candidates (L2, L3, L4, D1) were stopped by controls we checked at runtime or in the code: the ban on complex expressions in `where[]`, the attribute allow-lists, and escaping with `PDO::quote()` (we captured the actual SQL in the database log).
4. **The three approaches are complementary, and none could decide a finding alone.** The LLM had the widest coverage (12 of 13 findings) and was the only approach that explained the logic flaw in L1. However, 7 of its 12 findings were false positives. SAST covered the whole repository and supported 8 of the 13 findings, but it was noisy: 98% of the hit locations were discarded. It also could not see sanitizers or the CSP. DAST tested the real defences of the running system, but it reached **none** of the three confirmed bugs. They are on a WebSocket channel, an admin `#hash` route and outgoing email.
5. **Extended context (Experiment B) improved the evidence, not the accuracy.** Run B gave 51 checkable citations against 18 in run A, and it covered all ten Phase 1 flows. Both runs made exactly 3 claims that were later confirmed.
6. **Every verdict needed independent verification at runtime or in the code.** We used database query logs, a real browser with and without the CSP, the vendored library code, a real delivered email, and the deployment's PHP. The recommended workflow is in §10.
7. **All three confirmed findings are fixed** (`phase7-remediation/espocrm-remediation.patch`). Each fix was re-tested at runtime, and Semgrep was run again on the patched code (499 → 496 hits; the L1 and L7 sink hits are gone).

## 1.5 Tool output versus independently verified findings {#s1-5}

<div class="box key">
<p><span class="tag t-tool">TOOL OUTPUT</span> <b>Sections 4, 5 and 6 (Phases 2–4)</b> report what each approach produced, with only that approach's <i>initial assessment</i> (Potentially valid / Likely false positive / Needs investigation). None of these is a verdict, and no finding there is called a vulnerability.</p>
<p><span class="tag t-ver">VERIFIED</span> <b>Section 7 (Phase 5)</b> is the only place where a finding is classified as Confirmed, False positive, Unconfirmed or Duplicate. Each classification rests on a control or a behaviour that we checked ourselves, in the deployed code or at runtime. Sections 8–10 use the Section 7 verdicts and add no new ones.</p>
<p><b>Finding IDs.</b> The LLM candidates are L1–L12, the SAST findings are S1–S7 and the DAST findings are D1–D6. A finding reported by several approaches is counted once, under its L-ID. D2 is merged into D1 (same issue), and S1–S7 and D3–D6 are recorded as duplicates of the L-findings they test (§7.1).</p>
</div>
