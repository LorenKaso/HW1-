# 8. Comparison and Evaluation {#s8}

This section uses the §7 verdicts only and adds no new classification. The source is `phase6-compare/`. `make_chart.py` recomputes every count quoted here, stops with an error if `matrix.csv` disagrees with `phase5-verify/findings.csv`, and draws Figure 1.1.

## 8.1 Consolidated Findings Matrix {#s8-1}

There is one row per unique underlying issue: the same 13 findings and IDs as §7. **How the columns are counted:**

- **LLM = Yes** if either experiment reported the issue as a finding, including findings the run itself rated *likely false positive*. A path that a run only listed as "safe" does not count.
- **SAST = Yes** if a custom rule reported the sink, or the same class of sink where noted.
- **DAST = Yes** for a ZAP alert or a Phase 4 manual test of the issue.

@@csv phase6-compare/matrix.csv | finding_id:Finding ID | vulnerability_type:Vulnerability type | llm:LLM | sast:SAST | dast:DAST | final_classification:Final classification | source_ids:Source IDs

Notes on the matrix:

1. **L2, DAST = No:** D6 tested the neighbouring `q` parameter, not `where[]`.
2. **L6 and L10, matched by class.** S3's three hits are in `Tools/EmailNotification/Processor.php`, a third site with the same unencoded-HTML bug. L10 also has a line-level hit (`Formatter.php:127`), which Phase 3 had dismissed.
3. **L8, a different code path.** S6 (`wysiwyg/detail.tpl:7`) and D3 (a KB article) both exercise the DOMPurify display path. L8's weak-sanitizer sink itself was matched only by an audit WARNING that was not taken forward (`wysiwyg.js:614`).

**A stricter reading.** Two choices in the matrix are generous: it counts LLM findings the model itself rated likely false positive, and it counts manual tests as DAST. Counting only the issues a run actually *claimed*, and only ZAP's own alerts, gives:

| | Rows reported | Confirmed | False positive | Unconfirmed |
|---|---|---|---|---|
| LLM, claimed only (drops L9, L11, L12) | 9 | 3 (L1, L7, L10) | 4 (L2, L3, L4, L8) | 2 (L5, L6) |
| DAST, ZAP alerts only (drops the manual tests) | 1 | 0 | 1 (D1) | 0 |

**Totals per approach**

| | LLM | SAST | DAST |
|---|---|---|---|
| Findings in the matrix | 12 | 8 | 5 |
| Confirmed | **3** (L1, L7, L10) | **3** (L1, L7, L10) | 0 |
| False positive | 7 (L2, L3, L4, L8, L9, L11, L12) | 3 (L8, L11, L12) | 5 (L4, L8, L9, L12, D1) |
| Unconfirmed | 2 (L5, L6) | 2 (L5, L6) | 0 |
| Share of its matrix findings that were false positives | 58% | 38% | 100% |

**Overlap**

| Reported by | Count | Findings |
|---|---|---|
| LLM only | 2 | L2, L3 |
| SAST only | 0 | – |
| DAST only | 1 | D1 |
| LLM + SAST | 6 | L1, L5, L6, L7, L10, L11 |
| LLM + DAST | 2 | L4, L9 |
| All three | 2 | L8, L12 |
| **Total** | **13** | Ten were reported by at least two approaches. |

**Detection trade-offs**

| | LLM (runs A + B) | SAST (Semgrep, custom rules) | DAST: ZAP | DAST: manual tests |
|---|---|---|---|---|
| Raw output | 21 listed findings (A 9, B 12) | 499 hits at 480 locations | 25 alert types; 5 in-scope SQLi instances | 4 tests (D3–D6) |
| After its own triage | 12 unique | 7 findings (S1–S7) at 11 locations; 469 of the 480 locations (98%) discarded | 2 alert groups (D1, D2) | 4 safe results |
| What it covers | 32 selected files | the whole repository, 4,143 files | 208 spidered URLs and 18 AJAX URLs | 4 chosen paths |
| Cost of triage and verification | 69 citations and 48 code blocks checked (0 invented); controls outside the files needed Phase 5 | the largest triage load (499 hits) | small: few alerts, re-checked by hand | high per test |
| Strength | found mechanisms that depend on application logic (the L1 quoting order, L2, L6) | broad and repeatable; supported 8 of the 13 findings | tests the running system | tests the real defences |
| Weakness | could not see controls outside its files | noisy; no SQL coverage; blind to sanitizers and the CSP | reached little of the relevant logic | covers only what someone thought to test |

## 8.2 Discussion {#s8-2}

### Q1. Which approach identified the largest number of confirmed vulnerabilities?

**The LLM and SAST tie with 3 each (L1, L7, L10). DAST confirmed 0.** All three confirmed findings are in the LLM + SAST overlap, and DAST reached none of them.

- **L1 (OS command injection):** both LLM runs described the mechanism, that the sequential `str_replace` undoes `escapeshellarg`. SAST flagged the `shell_exec` sink, but its rule says nothing about the replacement order.
- **L7 and L10:** these are HTML injection, not XSS. They render in contexts where script does not run: an admin page with a strict CSP, and a mail client.

The tie hides a difference in quality. The LLM **explained** why each confirmed sink was dangerous. SAST only **pointed at** the sink, and for L10 its line-level hit (`Formatter.php:127`) had even been dismissed during triage.

### Q2. Which approach produced the largest number of false positives?

It depends on what is counted:

- **By number of verified findings: the LLM, with 7** (L2, L3, L4, L8, L9, L11, L12). It had itself rated five of these likely false positive in at least one run. Counting only the issues it claimed, the number is 4 (L2, L3, L4, L8).
- **By rate: DAST.** All 5 of its matrix findings were false positives. Four of them were manual tests of LLM hypotheses, which already came back safe in Phase 4. ZAP's own alerts produced one finding (D1), and it was false.
- **By raw noise: SAST, by a wide margin.** 469 of its 480 hit locations (98%) were discarded before verification. Of its 8 matrix rows, 3 were false positives, 3 were confirmed and 2 remain unconfirmed.

### Q3. Which vulnerabilities were identified only by the LLM?

**L2 and L3**, both SQL injection candidates inside the ORM query builder. **Both are false positives.** For L2, the list API forbids complex expressions in `where[]` and returns 403 before any SQL is built. For L3, `{value}` is always escaped and then quoted through `PDO::quote()`. **No finding that only the LLM reported survived verification.**

### Q4. Which vulnerabilities were identified only by SAST?

**None of the 13.** The custom rules were written around EspoCRM's sinks *after* Phase 2, so each promoted result mapped to an LLM finding. SAST did reach code that no other approach analysed, and these points are worth noting:

- **The notification-email processor** (`EmailNotification/Processor.php:326, 492, 797`). The LLM was never given this file. Phase 5 analysed it within L6/L10, as the same bug class as the confirmed L10.
- **`Formatter.php:127`**, the exact line of the confirmed L10. It was flagged by SAST but dismissed during triage.
- **Six dismissed ERROR hits** that were not verified further (§5.4).

### Q5. Which vulnerabilities were identified only by DAST?

**D1**, ZAP's SQL injection alerts on the stream-list parameters (`after`, `maxSize`, `offset` on `/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream`). **It is a false positive.** The true and false conditions return the same response apart from a server-clock timestamp, and `orderBy` is limited by an allow-list (HTTP 400).

### Q6. Which vulnerability categories were more difficult for the LLM to identify?

The difficulty was less in **finding** sinks than in **judging whether they were exploitable**.

| Category | LLM findings | Verified outcome | What made it hard |
|---|---|---|---|
| SQL injection | L2, L3, L4 | all 3 false positive | The deciding controls sit elsewhere in the ORM call chain: where the complex-expression ban is applied, and the expression serializer plus `PDO::quote`. The two runs also disagreed on L3 and L4. |
| XSS | L7, L8, L9, L11, L12 | L7 confirmed (as HTML injection); 4 false positive | The outcome depended on defences that are only visible at runtime or outside the given files: the CSP (L8); the HMAC hash, existence check and JSON escaping (L9); DOMPurify behaviour in a real browser (L11, L12). |
| Template injection | L5 | unconfirmed | It depends on compiler flags inside a third-party library fork that the model was not given. |
| OS command injection | L1 | **confirmed** | Handled best: the flaw is entirely in visible code. |
| HTML injection | L6, L10 | L10 confirmed, L6 unconfirmed | The output goes to email or PDF. L6's record-controlled value is limited by a validator the models did not see. |

**SQL injection was the weakest category**: all of the LLM's SQL candidates failed verification. **L8 shows the opposite problem.** Both runs said that no attached view enables the weak sanitizer. That was true for the files they were given, but three views outside the bundle do enable it.

### Q7. Did providing additional architectural context improve LLM results?

**It improved the quality of the evidence, but not the accuracy in any clear way.**

| Scored against §7 | Run A (limited) | Run B (extended) |
|---|---|---|
| Issues claimed | 7 | 8 |
| Claims confirmed | 3 (L1, L7, L10) | 3 (L1, L7, L10) |
| Claims later found false positive | 3 (L2, L3, L8) | 3 (L2, L4, L8) |
| Claims still unconfirmed | 1 (L5) | 2 (L5, L6) |
| "Likely false positive" ratings that §7 agreed with | 2 of 2 (L4, L9) | 4 of 4 (L3, L9, L11, L12) |

- **Evidence:** B gave 51 checkable citations against A's 18 (2.8 times as many) and traced longer chains.
- **Calibration:** B reported more paths and then correctly rated more of them as likely safe.
- **Stability:** A and B rated L3 and L4 in opposite directions, so each run was wrong on one of them. With only one run per setting, part of the difference between A and B may be run-to-run variation.
- **The core result did not depend on context:** L1, the most important finding, was argued almost identically without it.

### Q8. Did the LLM correctly identify source-to-sink data flows?

**Mostly yes for the flows themselves, and less often for whether a control stops them.** All 69 citations point to real lines, and 47 of the 48 quoted code blocks match exactly (the other is shortened with `...`).

| Verification result | Findings |
|---|---|
| The flow holds in the code, and no sufficient control was found | **L1** (including the `:scope`-before-`:id` precondition, which we found in the shipped metadata), **L10** (the values really are not HTML-encoded) |
| The flow holds, but a control stops exploitation | L3, L4 (escaping and `PDO::quote`); L8 (flow and sanitizer bypass are real, but the CSP blocks them); L9 (the hash gate); L11, L12 (DOMPurify) |
| The flow stops before the sink | L2 (the complex-expression ban; the runs had flagged this dependency as open) |
| The flow is incomplete or imprecise | L5 (it needs a parent record, and the library flags block object access); L6 (the ID is pattern-validated); L7 (confirmed, but the path to the title is through the **scope** part of the value, which Phase 5 established) |

The runs listed missing files instead of inventing what they do, which made the open points checkable. For example, the `Formatter.php` step that L10 named as unknown does indeed apply no encoding.

### Q9. Did SAST identify suspicious code patterns that were not exploitable?

**Yes, many.**

- **Verified false positives:** L12 (`{{{htmlValue}}}`, where the value passes through DOMPurify and rendered as text), L11 (S7), and L8 (not exploitable with the shipped CSP).
- **A flagged sink that is safe:** the second `shell_exec` in S1 (`Pusher.php:414`) is protected by an allow-list.
- **A rule mismatch:** `Upgrade.php:504` is `shell_exec("echo test")`, a fixed string.
- **Audit noise:** the broad triple-stash and DOM-sink rules produced 483 of the 499 hits and very few candidates.
- **The only taint rule returned 0 hits.** L1's input arrives as a WebSocket message, not through a `Request` getter, so the data-flow rule could not see the most dangerous path.
- **The reverse problem also appeared.** After the fix, SAST still flags `Formatter.php:127`, because the pattern rule cannot see the `htmlspecialchars` around `nl2br` (§9.4).

### Q10. Did DAST fail to identify vulnerabilities because it did not reach the relevant functionality?

**Yes, clearly.** DAST failed to reach **all three confirmed findings**, as well as the open analyses L5, L6 and L11:

| Finding | Why DAST did not reach it |
|---|---|
| L1 | The WebSocket daemon is off by default, and the sink is reached through a WAMP message, not an HTTP request. |
| L5 | It needs a user to write a template that is then compiled on the server. |
| L6, L10 | The output goes to an email client or a PDF, which a web scanner never sees. |
| L7 | It is a client-side `#hash` route in the admin area, and ZAP does not fuzz URL fragments. |
| L11 | It needs an inbound email (or a created Email record) and a later page view. |

ZAP's coverage was 208 GET URLs plus 18 AJAX URLs. None of them was the unsubscribe entry point, an email template, a PDF or the WebSocket, and none carried a full-text `q` parameter. **Stored XSS** needs content to be submitted and then viewed, and the scan did neither. **Reaching a page is not the same as testing the flaw.** D3 tested the DOMPurify field rather than L8's weak path, D5 used only an invalid hash, and D6's true/false comparison was weak. Phase 5 closed all three with stronger tests. ZAP also raised *Vulnerable JS Library* (High) for DOMPurify 2.5.6. It is a version alert, not an injection finding, but it leaves an open question for L11 and L12.

### Q11. What combination of approaches would you recommend for a real software development organization?

**All of them, in a pipeline that ends with verification.** In this study no approach alone could decide any finding. All 8 false positives, both open items and all 3 confirmed findings needed runtime or code-level verification. The recommended workflow is in §10.5. In short:

1. **Map the architecture and data flows first**, and give the map to the later steps.
2. **Run custom SAST rules in CI** on every change.
3. **Use LLM review** on high-risk components that depend on application logic, with mandatory citations, run more than once.
4. **Run authenticated DAST with seeded data**, add scripted submit-then-view tests, and test non-HTTP channels explicitly: WebSocket, inbound mail, outgoing mail capture, and PDF.
5. **Require manual verification at the sink** before any verdict.
6. **Fix confirmed issues at the root cause, and harden weak layers** even when another control currently blocks the attack (L8).
