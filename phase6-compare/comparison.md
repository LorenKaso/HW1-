# Phase 6 – Comparison and Evaluation (report §8)

**Application:** EspoCRM 9.0.0, commit `edc39c2`.
**Inputs:** Phase 2 (`phase2-llm/`), Phase 3 (`phase3-sast/`), Phase 4 (`phase4-dast/`). Final
classifications and verification evidence come from Phase 5 (`phase5-verify/`).

**Result: 13 unique findings, of which 3 are Confirmed (L1, L7, L10), 8 are False positive and 2 are Unconfirmed (L5, L6).**

Files in this folder:
- `matrix.csv`: the consolidated matrix with source IDs, per-run LLM detail and notes.
- `make_chart.py`: recomputes the counts quoted here, stops if the matrix disagrees with
  `phase5-verify/findings.csv`, and draws the chart.
- `detection-overlap.png`: the chart, also for use in the Executive Summary.

![Classification per approach and overlap](detection-overlap.png)

---

## 8.1 Consolidated findings matrix

One row per unique underlying issue, using the same 13 findings and IDs as Phase 5 (§7.4).

**How the columns are counted** (the same convention as Phase 5):
- **LLM = Yes:** either experiment reported the issue as a finding, including findings it rated *likely false positive* itself. A path a run only listed as safe does not count.
- **SAST = Yes:** a custom Semgrep rule reported the sink, or the same class of sink where noted.
- **DAST = Yes:** a ZAP alert, or a Phase 4 manual test of the issue (D3–D6).
- **Duplicates:** D3–D6 are merged into L8, L12, L9 and L4. D1 and D2 are one finding (D1). S1–S7 are merged into the matching L rows.

| Finding | Vulnerability type | LLM | SAST | DAST | Final classification |
|---|---|---|---|---|---|
| L1 | OS command injection – WebSocket access check | Yes | Yes | No | **Confirmed** (RCE as root; needs WebSocket enabled) |
| L2 | SQL injection – `where[]` complex expression | Yes | No | No¹ | False positive |
| L3 | SQL / ORM-expression injection – custom where `{value}` | Yes | No | No | False positive (code reading) |
| L4 | SQL injection – full-text `textFilter` / `q` | Yes | No | Yes (D6) | False positive |
| L5 | Server-side template injection – LightnCandy | Yes | Yes | No | Unconfirmed |
| L6 | HTML injection – Htmlizer helpers | Yes | Yes² | No | Unconfirmed (HTML injection, not XSS) |
| L7 | DOM-based XSS / HTML injection – template-manager title | Yes | Yes | No | **Confirmed** (HTML injection, not XSS; admin-only) |
| L8 | Stored XSS – weak sanitizer on template bodies | Yes | Yes³ | Yes (D3)³ | False positive (blocked by CSP) |
| L9 | Reflected XSS – unsubscribe entry point | Yes | No | Yes (D5) | False positive |
| L10 | HTML injection – outgoing email template | Yes | Yes | No | **Confirmed** (HTML injection, not XSS; delivered email) |
| L11 | Stored XSS – inbound email iframe | Yes | Yes | No | False positive (DOMPurify strips payload; CSP inherited) |
| L12 | Stored XSS – stream post | Yes | Yes | Yes (D4) | False positive |
| D1 | SQL injection – stream list parameters | No (judged safe) | No | Yes (ZAP) | False positive |

1. D6 tested the neighbouring `q` parameter, not `where[]`.
2. **Match by class, not by line.** S3's three hits are in `Tools/EmailNotification/Processor.php`, a third site of the same unencoded-HTML class. Phase 5 maps S3 to L6 and L10. No rule hit the L6 helper lines themselves. L10 also has a line-level hit (`Formatter.php:127`, which Phase 3 dismissed).
3. **Different code path.** S6 (`wysiwyg/detail.tpl:7`) and D3 (a KB article body) both exercise the DOMPurify display path. L8's weak sanitizer sink was matched only by an unpromoted audit-rule WARNING (`wysiwyg.js:614`). Phase 5 tested the weak path itself in a browser.

**Reading the matrix strictly.** Two choices above are generous. Counting only the LLM issues a run
actually *claimed*, and only ZAP alerts for DAST, gives:

| | Rows reported | Confirmed | False positive | Unconfirmed |
|---|---|---|---|---|
| LLM, claimed only (drops L9, L11, L12) | 9 | 3 (L1, L7, L10) | 4 (L2, L3, L4, L8) | 2 (L5, L6) |
| DAST, ZAP alerts only (drops D3–D6) | 1 | 0 | 1 (D1) | 0 |

### Totals per approach

| | LLM | SAST | DAST |
|---|---|---|---|
| Findings in the matrix | 12 | 8 | 5 |
| Confirmed | 3 (L1, L7, L10) | 3 (L1, L7, L10) | 0 |
| False positive | 7 (L2, L3, L4, L8, L9, L11, L12) | 3 (L8, L11, L12) | 5 (L4, L8, L9, L12, D1) |
| Unconfirmed | 2 (L5, L6) | 2 (L5, L6) | 0 |
| Share of its matrix findings that were false positives | 58% | 38% | 100% |

### Overlap

| Reported by | Count | Findings |
|---|---|---|
| LLM only | 2 | L2, L3 |
| SAST only | 0 | – |
| DAST only | 1 | D1 |
| LLM + SAST | 6 | L1, L5, L6, L7, L10, L11 |
| LLM + DAST | 2 | L4, L9 |
| All three | 2 | L8, L12 |
| **Total** | **13** | |

Ten findings were reported by at least two approaches. This is the set Phase 5 verified in full under
§7.1; it also verified L2 in full.

### Detection trade-offs

| | LLM (Claude Opus 5.5, runs A + B) | SAST (Semgrep 1.186.0, custom rules) | DAST: ZAP 2.17.0, authenticated | DAST: manual tests |
|---|---|---|---|---|
| Raw output | 21 listed findings (A 9, B 12) | 499 hits at 480 `file:line` locations (16 ERROR, 67 WARNING, 416 INFO) | 25 alert types; 5 SQL injection instances in scope | 4 tests (D3–D6) |
| After its own triage | 12 unique findings | 7 findings (S1–S7, 11 locations); 469 of 480 locations (98%) did not become one of S1–S7 | 2 alert groups (D1, D2) | 4 safe results |
| What it covers | 32 selected files | whole repository, 4,143 files | 208 spidered URLs + 18 AJAX URLs | 4 chosen paths |
| Triage and verification cost | 69 citations and 48 code blocks checked (0 invented); controls outside the files needed Phase 5 | largest triage load: 499 hits; the 7 dismissed ERROR hits got a code-reading reason only (Phase 3 §3), no verification | small: few alerts, re-checked by hand | high per test |
| Strength | found mechanisms that need application logic (L1 quoting order, L2, L6) | broad and repeatable; supported 8 of the 12 LLM findings | tests the running system | tests real defences |
| Weakness | did not see controls outside its files | noisy; no SQL coverage; cannot see sanitizers or CSP | reached little of the relevant logic | covers only what someone thought of |

---

## 8.2 Discussion

### Q1. Which approach identified the largest number of confirmed vulnerabilities?
**The LLM and SAST tie, each with 3** (L1, L7, L10); **DAST confirmed 0.** All three confirmed
findings were reported by both the LLM and SAST (the LLM + SAST overlap), and none was reached by DAST.

- **L1 – OS command injection (WebSocket access check).** The one true code-execution bug. Both LLM
  runs described the mechanism (sequential `str_replace` undoes `escapeshellarg`); SAST flagged the
  `shell_exec` sink but its rule said nothing about ordering. Phase 5 **reproduced the injection at
  runtime** in the deployment's own PHP 8.3.16: the shipped `webSocket.json` lists `:scope` before
  `:id`, and a crafted topic made the injected command run (`id` → `uid=0(root)`). Because the official
  image starts the WebSocket daemon as root (`docker-websocket.sh`, no privilege drop), it is RCE as root,
  reachable by an authenticated user once the (optional, supported) WebSocket feature is enabled; the
  full network path was not driven, but the mechanism is proven.
- **L7 and L10 – HTML injection (not XSS).** L7: the admin template-manager title renders a live
  element from the URL scope segment at runtime. L10: record free-text fields reach outgoing-email
  HTML unencoded, shown by a real delivered email (MailHog capture). Both go to contexts (admin DOM
  with a strict CSP; a mail client) where script does not execute, so they are content injection, not
  XSS.

DAST confirmed nothing because none of the three is an HTTP-scan target (WebSocket, admin `#hash`
route, outgoing email).

### Q2. Which approach produced the largest number of false positives?
It depends on what is counted. All three measures come from this investigation:

- **By count of verified findings: the LLM**, with 7 (L2, L3, L4, L8, L9, L11, L12). It had itself rated some of these *likely false positive* in at least one run (L3, L4, L9, L11, L12). Counting only the issues it claimed, it has 4 (L2, L3, L4, L8).
- **By rate: DAST.** All 5 of its matrix findings were false positives. Four of those were manual tests of LLM hypotheses, which had returned a safe result already in Phase 4. ZAP's own alerts produced one finding (D1), and it was false.
- **By raw noise: SAST, by a wide margin.** Of 480 distinct locations, 469 (98%) were discarded before verification. 3 of its 8 matrix findings were false positives after verification (L8, L11, L12); of the rest, 3 were confirmed (L1, L7, L10) and 2 remain open (L5, L6).

### Q3. Which vulnerabilities were identified only by the LLM?
**L2 and L3**, both SQL injection candidates inside the ORM query builder. Both are **false positives**:
- **L2:** the list API forbids complex expressions in `where[]`, and returns 403 before any SQL is built.
- **L3:** `{value}` is always escaped and then quoted through `PDO::quote` (verified by code reading).

SAST had no rule for SQL built by this ORM, and ZAP raised nothing on these paths. No finding that
only the LLM reported survived verification.

### Q4. Which vulnerabilities were identified only by SAST?
**None** of the 13 verified findings. SAST's custom rules were written around EspoCRM sinks after
Phase 2, so each promoted result mapped to an LLM finding.

SAST did reach code that no other approach analysed. These points are not separate Phase 5 findings:
- **Notification emails** (`EmailNotification/Processor.php:326, 492, 797`). The LLM was not given this file. Phase 5 analysed it inside L6/L10 (HTML injection — L10 confirmed, L6 unconfirmed).
- **`wysiwyg.js:777`** is part of S7, but Phase 5's L11 analysis covers only `body.js:191`.
- **Six ERROR-level hits that Phase 3 dismissed and Phase 5 did not verify** (appendix below).

### Q5. Which vulnerabilities were identified only by DAST?
**D1**, ZAP's SQL injection alerts on stream list parameters: `after`, `maxSize` and `offset` on
`/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream`. It is a **false positive**: true and
false conditions returned the same response apart from a timestamp, and `orderBy` is limited by an
allow-list (HTTP 400). The hand re-checks covered `after` and `orderBy`, both on `/api/v1/Stream`;
`maxSize`, `offset` and the user-stream URL were not re-checked one by one.

### Q6. Which vulnerability categories were more difficult for the LLM to identify?
The difficulty was less in finding sinks than in judging whether they were exploitable.

| Category | LLM findings | Verified outcome | What made it hard |
|---|---|---|---|
| SQL injection | L2, L3, L4 | all 3 false positive | The deciding controls sit in the ORM call chain: where the complex-expression ban is applied (L2), and the expression serializer plus `PDO::quote` (L3, L4). The runs also disagreed on L3 and L4. |
| XSS | L7, L8, L9, L11, L12 | 1 confirmed as HTML injection (L7), 4 false positive (L8, L9, L11, L12) | The outcome depended on runtime or out-of-file defences: CSP (L8), HMAC hash, existence check and JSON escaping (L9), DOMPurify behaviour in a real browser (L11, L12). L7 was the LLM's one XSS claim that held — though as HTML injection, since the CSP stops script. |
| Template injection | L5 | unconfirmed | It depends on compiler flags inside a third-party library fork that was not provided. |
| OS command injection | L1 | **confirmed** (RCE as root) | Handled best: the flaw is in visible code. Phase 5 reproduced the injection at runtime; a full end-to-end exploit also needs the WebSocket daemon enabled. |
| HTML injection | L6, L10 | L10 confirmed, L6 unconfirmed | The output goes to email or PDF. L10 was shown in a delivered email; L6's record-controlled value is limited by a validator the models did not see. |

- **SQL injection was the weakest category:** every one of its SQL candidates failed verification.
- **L8 shows the opposite problem.** Both runs said no attached view enabled the weak sanitizer. That was true for the files given, but three views outside them enable it. Our own reconnaissance supplied that fact. The final result was still a false positive, because of the CSP.

### Q7. Did providing additional architectural context improve LLM results?
**It improved the quality of the evidence, but not the accuracy in any clear way.**

| Scored against Phase 5 | Run A (limited) | Run B (extended) |
|---|---|---|
| Issues claimed | 7 | 8 |
| Claims confirmed | 3 (L1, L7, L10) | 3 (L1, L7, L10) |
| Claims later false positive | 3 (L2, L3, L8) | 3 (L2, L4, L8) |
| Claims still unconfirmed | 1 (L5) | 2 (L5, L6) |
| "Likely false positive" ratings that Phase 5 agreed with | 2 of 2 (L4, L9) | 4 of 4 (L3, L9, L11, L12) |

- **Evidence:** B gave 51 checkable citations against A's 18 and traced longer chains.
- **Claims:** B's one additional surviving candidate is L6, a scope-limited HTML injection that Phase 5 judged largely mitigated for record editors. Both runs made 3 claims that turned out false.
- **Dismissals:** B reported more paths and then correctly rated more of them as likely safe (4, against A's 2). A had also listed L11 and L12 as safe without reporting them.
- **Stability:** A and B rated L3 and L4 in opposite directions. L3 and L4 are both false positives, so each run was wrong on one of them. With one run per setting, part of the A/B difference may be run-to-run variation.
- **Core results:** the two issues rated strongest in Phase 2, L1 and L2, were argued almost identically without context. L1 is now confirmed — the strongest finding, RCE as root — while L2 was disproved.

### Q8. Did the LLM correctly identify source-to-sink data flows?
**Mostly yes for the flows, and less often for whether a control stops them.**
- **The cited code is real.** All 69 citations point to real lines (5 short file names needed manual resolution). Of the 48 quoted code blocks, 47 match exactly and 1 is shortened with `...`.

| Verification result | Findings |
|---|---|
| Flow held in code, and no sufficient control was found | L1 (including the `:scope` before `:id` precondition), L10 (values really are not HTML-encoded) |
| Flow held, but a control stops exploitation | L3 and L4 (escaping and `PDO::quote`), L8 (flow and sanitizer bypass real: 9 of 10 test vectors loaded, none ran with the CSP and 5 ran with it bypassed), L9 (gate identified; JSON escaping confirmed), L11 (path traced correctly; DOMPurify strips the payload in the iframe at runtime), L12 (DOMPurify; the LLM itself rated it likely safe) |
| Flow stops before the sink | L2 (complex-expression ban on every reachable `where[]` entry point; the runs had flagged this dependency as open) |
| Flow incomplete or imprecise | L5 (email templates reach the compiler only with a parent record; object access is blocked by library flags), L6 (the record-controlled ID is pattern-validated), L7 (confirmed, but the LLM's trace was imprecise: the route to the title is through the *scope* part of the URL value, which Phase 5 pinned in code) |

The runs listed missing files instead of inventing their behaviour. That made the open points
checkable. The `Formatter.php` step that L10 named as unknown does turn out to apply no encoding.

### Q9. Did SAST identify suspicious code patterns that were not exploitable?
**Yes.**
- **Verified false positives:** **L12** (`{{{htmlValue}}}`; the value passes through DOMPurify and rendered as text in a real browser) and **L8** (not exploitable with the shipped CSP). For L8, S6 itself points at the DOMPurify display path.
- **A flagged sink that is safe:** the second `shell_exec` hit in S1 (`Pusher.php:414`) is protected by an allow-list that keeps only `[A-Za-z0-9-]` (Phase 5, L1 sink 2).
- **A rule mismatch:** `Upgrade.php:504` is `shell_exec("echo test")`, a fixed string that the "non-literal" rule matched.
- **Audit-rule noise:** the broad triple-stash and DOM-sink rules produced most of the 499 hits and few candidates.
- **Taint analysis found nothing.** The only taint rule, `espo-request-to-shell` (Request getter → exec sink), returned 0 hits. Every SAST result came from a pattern rule. L1's input arrives as a WebSocket message, not through a Request getter, so the data-flow rule could not see the one path that Phase 5 found most dangerous.

The pattern is that SAST finds the raw sink reliably, but does not see the sanitizer, allow-list or CSP
that decides exploitability. The reverse risk also showed up: the only line-level hit on L8's real
sink was buried in the audit noise.

### Q10. Did DAST fail to identify vulnerabilities because it did not reach the relevant functionality?
**Yes — decisively.** DAST confirmed nothing, and it failed to reach **all three confirmed findings**
(L1, L7, L10) as well as the open analyses (L5, L6, L11). The three confirmed vulnerabilities each live
on a channel ZAP never touched — WebSocket, an admin `#hash` route, outgoing email. Phase 5 marks these
six findings as not reachable by DAST:

| Finding | Why DAST did not reach it |
|---|---|
| L1 | WebSocket daemon off by default; not an HTTP scan target |
| L5 | needs a user to author a template that is then compiled on the server |
| L6, L10 | output goes to an email client or a PDF |
| L7 | client-side `#hash` route in the admin area |
| L11 | needs an inbound email (or a created Email record) and a later page view |

- **ZAP's coverage:** it ran authenticated as admin and found 208 URLs (165 in scope, 43 external), all GET requests, plus 18 from the AJAX spider. None was for the unsubscribe entry point, email templates, PDF or WebSocket, and none carried a full-text `q` / `textFilter` parameter. ZAP raised no injection or XSS alert on any of L1–L12.
- **Stored XSS** needs content to be submitted and then viewed. The scan did not do that; L12 was reached only by the manual test D4.
- **Reaching a page is not the same as testing the flaw.** D3 tested the DOMPurify field, not L8's weak-sanitizer fields. D5 used only an invalid hash. D6's true/false comparison was weak because both sides were empty. Phase 5 closed all three with stronger tests: a real browser run for L8, a valid hash for L9 and a database query log for L4.

**A component alert worth recording:** ZAP also raised *Vulnerable JS Library* (High) for DOMPurify
2.5.6. It is a version alert rather than an injection or XSS finding, so it has no matrix row.
Phase 5 (§6) records that these advisories were not assessed. Because it relies on DOMPurify for L12
and L11, they remain an open question for both. The other alerts are outside injection and XSS
(configuration, information disclosure, authentication, and a *Buffer Overflow* long-string probe).
ZAP's *CSP Header Not Set* alert lists only JSON API responses and `sitemap.xml`; the HTML pages that
L7, L8 and L11 depend on do send the CSP (`phase5-verify/raw/security-headers.txt`).

### Q11. What combination of approaches would you recommend for a real software development organization?
**All of them in a pipeline that ends in verification.** In this study, none of the three alone could
decide any finding: all 8 false positives, both open items, and all 3 confirmed findings needed Phase
5's runtime verification. In particular, the one code-execution bug (L1) was confirmed only by
reproducing the injection at runtime — neither the LLM nor SAST could settle it on code reading alone.

1. **Map the architecture and data flows first,** and give the map to the later steps. With it, the LLM produced 2.8 times as many checkable citations (Q7).
2. **Use custom SAST rules in CI on every change.** They are cheap and repeatable, and they reached files the LLM was never given. Keep broad audit rules out of the blocking set, and record a reason for each dismissed hit.
3. **Use LLM review on high-risk components,** especially where logic matters (shell commands, query builders, templates). Require source-to-sink paths, citations and a "missing information" list. Run it more than once, since verdicts flipped (L3, L4). Treat both its claims and its "safe" ratings as unverified.
4. **Run authenticated DAST with seeded data,** and add scripted submit-then-view tests. Test non-HTTP and outbound channels explicitly: WebSocket, inbound mail, a mail-capture server for outgoing HTML, and generated PDFs. That is where every open finding here lies.
5. **Require manual verification before any verdict,** using runtime evidence at the sink: database query logs, a real browser with and without CSP, and the library code actually deployed. This is what settled L2, L4, L8, L9 and L12.
6. **Fix the confirmed findings, and fix weak layers even when something else blocks the attack.** L1's access-check command must be built as an argument array (e.g. Symfony `Process`), not by `str_replace` + `escapeshellarg`. L10's record values must be HTML-encoded before they reach email/PDF HTML. L7's `{{{title}}}` must be changed to the escaped `{{title}}`. Separately, L8 is safe only because of the CSP, which an administrator can disable (`clientCspDisabled`), so its weak sanitizer should still be replaced with DOMPurify.

---

## Phase 7 status

**Three vulnerabilities are confirmed (L1, L7, L10), so the "at least two confirmed findings"
threshold (§9/§12) is met, and Phase 7 fixes all three** (`phase7-remediation/remediation.md`, patch
`phase7-remediation/espocrm-remediation.patch`). The headline is **L1**, OS command injection in the
WebSocket access check — RCE as root, with the injection reproduced at runtime in the deployment's PHP
(`phase5-verify/raw/L1-cmdi-poc.txt`); the other two (L7, L10) are HTML/content injection. The fixes
follow Q11 step 6: L1's command is built as an argument array and run with Symfony `Process` (no
shell), L10's record values are HTML-encoded for the email HTML context, and L7's `{{{title}}}` becomes
`{{title}}`. Phase 7 re-tested each fix (L1: the same payload no longer runs; L7/L10: the markup shows
as text) and re-ran the custom Semgrep rules on the patched code. L1 exploitation requires the
optional WebSocket feature to be enabled; the full network path (daemon + authenticated subscribe) was
not driven, so a complete end-to-end PoC remains as follow-up work, but the vulnerability itself is
confirmed.

---

## Limitations of this comparison

- **The counting convention changes the numbers.** The stricter reading under §8.1 moves LLM false positives from 7 to 4 and DAST findings from 5 to 1 (the confirmed count, 3, is unchanged under the strict view).
- **Not all three approaches were independent.** The custom SAST rules were tailored using Phase 2 results, and D3–D6 deliberately tested LLM findings. So the overlap overstates independent agreement, and "SAST only = 0" is partly by construction.
- **Two SAST mappings are loose** (matrix notes 2 and 3).
- **Two findings remain open (L5, L6).** L1 is confirmed critical (RCE as root), reproduced at the injection-mechanism level; a full end-to-end exploit still requires enabling the WebSocket daemon and driving an authenticated subscribe.
- **L3 rests on code reading only,** and the LIKE branch of L4 was not re-run.
- **L8's result depends on configuration.**
- **Not everything in Phase 5 can be re-run from the repository.** Apart from the two L1 harnesses, its test scripts were not retained; every captured result is in `phase5-verify/raw/` (listed in `phase5-verify/verify-config.md`).
- **Each LLM experiment was run once.**

---

## Appendix – SAST ERROR hits outside the 13 findings

Phase 3 dismissed these hits (reasons in Phase 3 `comparison.md` §3, "Dismissed ERROR hits"), and Phase 5 did not verify them. They are
listed so that SAST's output is not understated. The notes are our reading of the code, **not a
verified classification**.

| Location | Rule | Note |
|---|---|---|
| `Core/Console/Commands/Upgrade.php:366` | exec, non-literal | command built from a command-line argument; not reachable over HTTP in this reading |
| `Core/Console/Commands/Upgrade.php:504` | exec, non-literal | `shell_exec("echo test")`: a fixed string, so a rule mismatch |
| `Core/Formula/Functions/ExtGroup/MarkdownGroup/TransformType.php:55` | email HTML | formula function; formulas are written by admins, but the argument can be record data |
| `Core/Htmlizer/Htmlizer.php:206` | email HTML | `nl2br` on every string value in `Htmlizer::format()`; a possible HTML-injection candidate for PDF output |
| `client/res/templates/admin/template-manager/edit.tpl:19, 25` | triple-stash | inserts child field views, not the URL value that L7 concerns |

(The seventh dismissed ERROR hit, `Tools/EmailTemplate/Formatter.php:127`, is covered by Phase 5
inside L10.)
