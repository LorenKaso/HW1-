# 10. Conclusions and Recommendations {#s10}

## 10.1 Which approach was most effective, and why? {#s10-1}

**For finding real vulnerabilities, LLM review was the most effective approach, but only once its output was verified.** It reported 12 of the 13 unique findings, including all 3 that were confirmed. It was the only approach that *explained* the one code-execution bug: why `escapeshellarg` fails when the substitutions run in sequence (L1). It also found L10 on its own, a path that our own reconnaissance had discarded. SAST tied on the number of confirmed findings (3), but only by pointing at sinks: it gave no reasoning, and it had dismissed the exact L10 line during triage. **DAST was the most effective at ruling things out.** It was the only approach that exercised the real defences (DOMPurify, the allow-lists, the hash check, the CSP), and it disproved its own SQL injection alerts with a controlled test. However, it confirmed nothing.

In the end, the decisive work was neither the LLM nor any tool, but **independent verification at the sink**. Every one of the 13 verdicts needed it: running the exact code in the deployment's PHP (L1), capturing the SQL in the database log (L4), a real browser run with and without the CSP (L7, L8, L11, L12), a real delivered email (L10), and reading the vendored library's flags (L5).

## 10.2 What were the main limitations of LLM-based analysis? {#s10-2}

- **It could not see controls outside the files it was given.** All three LLM SQL candidates were false positives, because the deciding controls (the complex-expression ban, the serializer, `PDO::quote`) were elsewhere in the call chain. For L8, both runs concluded "no view enables the weak sanitizer". That was true for the bundle and false for the application.
- **Its verdicts were unstable.** The two runs rated L3 and L4 in opposite directions, so a single LLM verdict is not reliable without verification.
- **It reasons about code, not about runtime.** It could not know what the CSP blocks, what DOMPurify 2.5.6 does to an mXSS payload, or that `Account.name` is pattern-validated while `description` is not.
- **The file selection decides the result.** The 32-file bundle and the excerpt of `BaseQueryComposer.php` shaped what it could conclude.
- **What worked well:** there was **no hallucinated evidence**. All 69 citations were real and no quoted code was altered. Its "Missing information" lists were honest and turned into precise checks for Phase 5. Architectural context (Experiment B) improved the evidence and coverage, not the accuracy.

## 10.3 What did SAST and DAST contribute? {#s10-3}

**SAST** gave **broad, repeatable coverage of the whole repository** (4,143 files), which the LLM, with 32 files, could not match. It supported 8 of the 13 findings, and it reached code the LLM was never given, such as the notification-email processor, which has the same bug class as L10. It also gave the **regression check** for the fixes: two of the three fixes disappear from its output. Its costs were noise (98% of hit locations discarded), no taint result (0 hits from the only data-flow rule), and blindness to sanitizers and the CSP. That blindness means it still flags the fixed L10 line.

**DAST** gave **runtime ground truth on the paths it reached**. It disproved its own five SQL injection instances with a controlled true/false test, and it showed that the stored and reflected XSS candidates it could reach were safe in the live system. The manual DAST tests were the first to exercise the real defences. Its limit was **reachability**: it touched none of the three confirmed bugs, which are on a WebSocket channel, an admin `#hash` route and outgoing email.

## 10.4 What types of vulnerabilities were missed? {#s10-4}

- **By DAST:** every vulnerability on a channel other than plain HTTP request and response. That covers OS command injection through WebSocket (L1), HTML injection into email and PDF (L6, L10), DOM injection through URL fragments (L7), server-side template injection (L5), and stored XSS that needs a submit-then-view sequence or inbound mail (L11, and L12 without the manual test).
- **By SAST:** SQL injection inside the ORM (no rule can model the composer and `PDO::quote`), reflected XSS through `str_replace` into a page template (L9), and **logic flaws that depend on order** (L1's sink was flagged, but not *why* it is exploitable). Its taint rule could not follow a WebSocket message.
- **By the LLM:** anything outside its 32 files, such as the notification-email processor and the views that disable purification (L8). It also missed every judgment that depends on runtime behaviour.
- **By all three, still open:** whether the published DOMPurify 2.5.6 advisories apply (L11, L12); the code generation of the LightnCandy fork (L5); records written through routes that skip validation (L6); and the full WebSocket network path for L1.
- **Outside this study's scope:** authentication, authorization, IDOR and configuration issues (for example ZAP's *Weak Authentication Method* and *HTTP Only Site* alerts) were not investigated, as the assignment requires.

## 10.5 Recommended workflow for combining LLM, SAST, DAST and manual verification {#s10-5}

1. **Reconnaissance first (manual).** Map the architecture, the inputs and the source-to-sink flows, including non-HTTP channels (WebSocket, mail in and out, PDF, CLI). This map is reused by every later step.
2. **SAST in CI, on every change.** Write custom rules for the application's real sources and sinks (here: `Request` getters, `{{{…}}}`, `shell_exec`, email HTML). Block the build only on targeted rules, keep audit rules as advisory, and record a reason for every dismissed hit. Add `pattern-not` clauses for the encoders you trust, so that fixed code stops alerting.
3. **LLM review for high-risk changes and components** (shell commands, query builders, template engines, sanitizers). Give it the reconnaissance context and require source-to-sink paths, exact citations and a "missing information" list. **Check the citations automatically** (as `check_citations.py` and `check_snippets.py` do here), **run it more than once**, and treat both its claims and its "safe" ratings as unverified hypotheses.
4. **Authenticated DAST with seeded data**, plus scripted *submit-then-view* tests for stored content. **Test the other channels explicitly:** a mail-capture server for outgoing HTML, an inbound-mail fixture, a WebSocket client and PDF output. That is where all three confirmed bugs here were.
5. **Manual verification at the sink before any verdict.** Use database query logs for SQL, a real browser with and without the CSP for XSS, the vendored library code actually deployed, and harnesses that run the exact vulnerable code. A verdict is only "False positive" when a specific, verified control stops the attack.
6. **Fix the root cause and re-test with the same tools.** Remove the shell, encode for the output context, and use an allow-list sanitizer where HTML is wanted. Keep the runtime PoC as a regression test, re-run SAST, and **harden weak layers even when another control currently blocks the attack.** L8's sanitizer is held only by a CSP that an admin can turn off.

**Bottom line.** The LLM is a strong hypothesis generator for logic flaws, SAST is a cheap and broad safety net, and DAST is a source of runtime ground truth. None of them is a verifier. In this study, independent verification changed or settled the outcome of every finding.
