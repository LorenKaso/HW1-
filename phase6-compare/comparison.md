# Phase 6 – Comparison and Evaluation (report §8)

**Application:** EspoCRM 9.0.0, commit `edc39c2`.
**Inputs:** Phase 2 (`phase2-llm/`), Phase 3 (`phase3-sast/`) and Phase 4 (`phase4-dast/`) only.

> **Status: final classification pending Phase 5.** Independent verification (Phase 5) is being
> finalised separately. Every cell or paragraph that needs a verified outcome is marked
> `FILL FROM PHASE 5`. All other numbers come from Phases 2–4 and are recomputed from
> `matrix.csv` by `make_chart.py`.

Files in this folder:
- `matrix.csv`: the consolidated matrix (24 rows, all columns, source IDs, notes).
- `make_chart.py`: derives every set and count quoted below, checks the totals, and draws the chart.
- `detection-overlap.png`: the chart, for the Executive Summary.

---

## 1. Counting rules

The three approaches report at different granularities: an LLM finding, a Semgrep hit, or a ZAP alert.
To count each underlying issue once (assignment §8.1), the same three rules are applied to every row.

**R1 – Same issue.** Two reports describe the same issue only if they have the **same sink operation
in the same component, reached from the same source path**. Several hits on that one path become one
row. Where a merge or split could be argued either way, a one-line reason is recorded in the `note`
column of `matrix.csv`.

**R2 – Detection.** An approach "detected" an issue only if it **reported it as a possible
vulnerability**:
- **LLM:** a run counts if it rated the issue *Potentially valid* or *Requires further investigation*.
  If a run listed the issue but rated it *Likely false positive*, or named it as safe, it is recorded
  as **mentioned, rated safe**, not as a detection. The `llm_runs` column shows what each run did.
- **SAST:** a rule hit counts. Phase 3's triage verdict is kept separately as the initial assessment.
- **DAST:** a ZAP alert counts. The manual tests D3–D6 exercised an issue and found it safe on the
  path they reached, so they are recorded as **tested, safe**, not as detections.

**R3 – Which tool output gets a row.**
- **SAST is counted by distinct `file:line` location.** Semgrep returned 499 results at 480
  locations, because the INFO audit rule re-matches lines that other rules also matched (for
  example `edit.tpl:2`, which is both an ERROR and an INFO hit). A location gets a row if it is:
  - an ERROR hit (all 16);
  - a hit Phase 3 promoted to an S-ID (adds the 2 WARNING hits of S7); or
  - an audit hit on the exact sink an existing row cites. Only `wysiwyg.js:614` qualifies; it is attached to L8.

  That gives 19 locations in the matrix (16 ERROR + 3 WARNING). The remaining **461 locations are
  audit-only** and appear only in the tally. (Phase 3 reported "483 noise" = 416 + 67 hits; that
  figure counts the 2 promoted S7 hits and 5 INFO re-matches of ERROR lines as noise.)
- **ZAP:** the report has 25 alert types. Only the 5 *SQL Injection* instances test an application input for injection or XSS, and all 5 are rows (D1, D2). The rest are outside the matrix:
  - **Vulnerable JS Library (High):** DOMPurify 2.5.6 in `espo.js`, with published "DOMPurify XSS via …" advisories. This is a component-version alert, not a detected data flow, so it is not a row. It bears directly on the sanitiser that L11, L12 and S6 depend on. Phase 4 filed it as a component alert without re-testing it, so it is passed to Phase 5 as an open question.
  - **Buffer Overflow (Medium, 9 instances, HTTP 500 on `entityType`):** an input-handling alert, but not injection or XSS.
  - **The rest** are header, CSP and configuration alerts.

### Corrections to the earlier phase mappings (made by applying R1)

| Earlier mapping | Correction | Reason |
|---|---|---|
| Phase 3: S3 → L6, L10 | Two rows of their own: S3 (`:326`, `:492`) and S3@797 | S3's hits are in `Tools/EmailNotification/Processor.php`. L10 is in `Tools/EmailTemplate/Processor.php` and L6 in `Core/Htmlizer/Htmlizer.php`. Inside S3, `:326`/`:492` run `Markdown::defaultTransform` on a user-written stream post (needs an account). `:797` runs `nl2br` on a note created from an inbound email. These are different sources and operations. |
| Phase 3: S6 → L8; Phase 4: D3 tested as L8 | S6 + D3 form their own row. L8's own SAST hit is `wysiwyg.js:614` | S6 (`wysiwyg/detail.tpl:7`) and D3 (KB body) are on the DOMPurify display path: only the *ForEdit* purification flag is disabled (`wysiwyg.js:290-298, 311-313`). L8's sink is `this.$summernote.html(getValueForEdit())` at `wysiwyg.js:614`, which uses `moderateSanitizeHtml`. Phase 3's coverage table already credited a `js-dom-xss` WARNING to L8 but gave it no S-ID. |
| Phase 3: S1 → L1 (2 hits) | `Pusher.php:123` → L1. `Pusher.php:414` is its own row, S1@414 | Same `shell_exec` family, but `:414` is reached from the handshake `authToken` (`Pusher.php:387`), not the subscribe topic. |
| Phase 3: S7 → L11 (2 hits) | `body.js:191` → L11. `wysiwyg.js:777` is its own row, S7@777 | `:777` (`htmlToPlain`) is outside the line ranges L11 and L8 cite. |
| Phase 3: `Formatter.php:127` dismissed | Re-attributed to L10 | `Formatter.php:127` applies `nl2br` to non-WYSIWYG, non-plain TEXT values without HTML escaping. It is the encoding step on L10's path: `Processor.php:275` calls `formatAttributeValue`, and the result reaches the `str_replace` sink at `:287`. Both lines are inside L10's cited range. L10's Phase 2 rationale names this exact step as unknown ("depends on Formatter.php, which was not attached"). |
| Phase 3: `Upgrade.php:366, 504` (both dismissed) | Two rows: T1 (`:366`) and T1@504 | `:366` runs a command built from `$upgradeId` (a CLI argument). `:504` is `shell_exec("echo test")`: a literal with no source, matched by the `nonliteral` rule by mistake. |

Hits that share a component with an LLM row but are kept separate:
- **T3** (`Htmlizer.php:206`) is the generic `nl2br` value formatter in `Htmlizer::format()`. It is called at `:333/:356/:398` for every string value. L6 is the `imageTag` / `checkboxTag` attribute interpolation.
- **T5** (`edit.tpl:19,25`) is `{{{subjectField}}}` / `{{{bodyField}}}`, which inserts child field-view HTML and is not fed by `location.hash`. L7 is `location.hash` → `{{{title}}}` at `edit.tpl:2`.
- **D1** is not L2. ZAP's SQL injection instances are `after`, `maxSize` (twice) and `offset` on `/api/v1/Stream` (D1), and `orderBy` on `/api/v1/User/{id}/stream` (D2). None of them is `where[]`.

Keeping **D1 and D2** apart is a judgement call. Both feed a stream list query, but they are on different endpoints and are stopped by different controls: D1 by typed values that give identical results, D2 by the `orderBy` allow-list. The split keeps Phase 4's IDs. Phase 4 also lists `order` and `orderBy` under D1, but the ZAP report has no `order` instance, and the `orderBy` instance is counted once here, in D2.

---

## 2. Consolidated findings matrix (§8.1)

One row per unique underlying issue (24 rows). In the "Detected" columns, **Yes** means the approach
reported the issue as a possible vulnerability (R2). "rated safe" and "tested, safe" mean the approach
looked at it and did not report it.

| Finding | Vulnerability type | LLM | SAST | DAST | Final classification |
|---|---|---|---|---|---|
| L1 | OS command injection – WebSocket subscribe topic | Yes | Yes | No | FILL FROM PHASE 5 |
| L2 | SQL injection – `where[]` `#` alias | Yes | No | No | FILL FROM PHASE 5 |
| L3 | SQL / ORM-expression injection – custom where `{value}` | Yes | No | No | FILL FROM PHASE 5 |
| L4 | SQL injection – full-text `q` / `textFilter` | Yes | No | No (D6 tested, safe) | FILL FROM PHASE 5 |
| L5 | Server-side template injection – LightnCandy | Yes | Yes | No | FILL FROM PHASE 5 |
| L6 | HTML injection – Htmlizer `imageTag` / `checkboxTag` | Yes | No | No | FILL FROM PHASE 5 |
| L7 | DOM-based XSS – template-manager title from `location.hash` | Yes | Yes | No | FILL FROM PHASE 5 |
| L8 | Stored XSS – `moderateSanitizeHtml` on template bodies | Yes | Yes (audit hit only) | No | FILL FROM PHASE 5 |
| L9 | Reflected XSS – unsubscribe entry point | No (rated safe) | No | No (D5 tested, safe) | FILL FROM PHASE 5 |
| L10 | HTML / placeholder injection – outgoing email template | Yes | Yes | No | FILL FROM PHASE 5 |
| L11 | Stored XSS – inbound email in same-origin iframe | No (rated safe) | Yes | No | FILL FROM PHASE 5 |
| L12 | Stored XSS – stream post re-parse | No (rated safe) | Yes | No (D4 tested, safe) | FILL FROM PHASE 5 |
| S1@414 | OS command injection – WebSocket handshake `authToken` | No (rated safe) | Yes | No | FILL FROM PHASE 5 |
| S3 | HTML injection – notification email, Markdown of stream post | No | Yes | No | FILL FROM PHASE 5 |
| S3@797 | HTML injection – notification email, `nl2br` of inbound email | No | Yes | No | FILL FROM PHASE 5 |
| S6 | Stored XSS – WYSIWYG display path (DOMPurify) | No | Yes | No (D3 tested, safe) | FILL FROM PHASE 5 |
| S7@777 | DOM XSS – `wysiwyg.js:777` `innerHTML` in `htmlToPlain` | No | Yes | No | FILL FROM PHASE 5 |
| D1 | SQL injection – `/api/v1/Stream` `after` / `maxSize` / `offset` | No | No | Yes | FILL FROM PHASE 5 |
| D2 | SQL injection – `/api/v1/User/{id}/stream` `orderBy` | No | No | Yes | FILL FROM PHASE 5 |
| T1 | OS command injection – `Upgrade.php:366` (CLI) | No | Yes | No | FILL FROM PHASE 5 |
| T1@504 | Rule mismatch – `shell_exec("echo test")` literal | No | Yes | No | FILL FROM PHASE 5 |
| T2 | HTML injection – formula `MarkdownGroup/TransformType.php:55` | No | Yes | No | FILL FROM PHASE 5 |
| T3 | HTML injection – Htmlizer value formatter (`Htmlizer.php:206`) | No | Yes | No | FILL FROM PHASE 5 |
| T5 | XSS – `template-manager/edit.tpl:19,25` child field views | No | Yes | No | FILL FROM PHASE 5 |

Notes on the IDs:
- **IDs** are the original phase IDs. The full trace back to raw output (Phase 2 run IDs `A:F1`, `B:CMDI-1`, Semgrep hit lines, ZAP instances) is in the `source_ids` column of `matrix.csv`. A suffix such as `@414` marks a hit split out of an original ID.
- **T rows** are Semgrep ERROR hits that Phase 3 dismissed during triage without a recorded reason. ID T4 is retired because that hit belongs to L10 (above).

### LLM detail by run (R2)

| Row | Run A (limited context) | Run B (extended context) |
|---|---|---|
| L1, L2, L5, L7, L8, L10 | claimed | claimed |
| L3 | claimed | rated likely FP |
| L4 | rated likely FP | claimed |
| L6 | side note inside F5 only | claimed |
| L9 | rated likely FP | rated likely FP |
| L11, L12 | listed as safe (not reported) | rated likely FP |
| S1@414 | listed as safe (token reduced to `[a-zA-Z0-9-]`) | listed as safe (only option injection into `command.php` remains) |
| S6 | cited `wysiwyg/detail.tpl:7` inside its L8 finding | cited it inside its L8 finding |

Run A listed 9 findings and claimed 7. Run B listed 12 and claimed 8. Together they claimed 9 unique
issues, and looked at and dismissed 4 more (L9, L11, L12, S1@414).

### Overlap of the three approaches (recomputed by `make_chart.py`)

| Detected by | Count | Rows |
|---|---|---|
| LLM only | 4 | L2, L3, L4, L6 |
| SAST only | 12 | L11, L12, S1@414, S3, S3@797, S6, S7@777, T1, T1@504, T2, T3, T5 |
| DAST only | 2 | D1, D2 |
| LLM + SAST | 5 | L1, L5, L7, L8, L10 |
| LLM + DAST / SAST + DAST / all three | 0 | – |
| None | 1 | L9 |
| **Total** | **24** | |

![Detection overlap](detection-overlap.png)

**Reported by at least two approaches (§7.1):** L1, L5, L7, L8 and L10. Two of these rest on SAST
evidence that Phase 3 did not promote: L8's audit-rule WARNING, and L10's dismissed `Formatter.php`
hit. No issue was detected by all three approaches, and no DAST detection overlaps with another
approach.

---

## 3. Detection trade-offs per approach

| | LLM (Claude Opus 5.5, runs A + B) | SAST (Semgrep 1.186.0, 7 custom rules, 6 with hits) | DAST tool (ZAP 2.17.0, authenticated) | DAST manual tests |
|---|---|---|---|---|
| Raw output | 21 listed findings (A 9, B 12) | 499 hits (16 ERROR, 67 WARNING, 416 INFO) at 480 distinct locations | 25 alert types; 5 in-scope SQL injection instances (plus 1 DOMPurify component alert, §1) | 4 tests (D3–D6) |
| Unique rows in the matrix | 13 (9 claimed, 4 rated safe) | 19 locations in 17 rows | 2 rows | 4 rows exercised (L4, L9, L12, S6) |
| Promoted / claimed after own triage | 9 claimed rows | 11 locations / 10 rows (= 7 Phase 3 IDs, S1–S7). Dismissed: 7 ERROR locations / 6 rows. Attached audit hit: 1 (L8) | 2 rows (D1, D2) | – (all rated safe) |
| Triage effort | 21 findings reviewed; 69 `file:line` citations and 48 quoted code blocks checked (0 invented) | 499 hits reviewed; 461 audit-only locations discarded as noise; 7 ERROR hits dismissed | 2 hand re-tests (`after` and `orderBy`, both on `/api/v1/Stream`); `maxSize` and `offset` not re-tested individually | 4 tests designed and run by hand |
| Code reach | 32 selected files | whole repo, 4,143 files | 208 spidered URLs (165 in context, 43 out of context, all GET) + 18 AJAX URLs | the 4 targeted paths |
| Contradicted by another approach before Phase 5 | L4: claimed by B, D6 tested safe. L11, L12, S1@414: rated safe by the LLM, flagged by SAST | 2 of the 17 rows tested safe by manual DAST (L12, S6); Phase 3 itself rated L11 and S7@777 likely FP; T1@504 is a pure rule mismatch | Both rows (D1, D2) rated likely FP after the hand re-tests | – |
| Confirmed / false positive / unconfirmed | FILL FROM PHASE 5 | FILL FROM PHASE 5 | FILL FROM PHASE 5 | FILL FROM PHASE 5 |

The trade-offs:
- **LLM:** high reach into application logic and the best explanations, but it is limited to the files it is given, and it accepts sanitisers it can see as sufficient.
- **SAST:** broad and repeatable, but noisy. 461 of 480 locations (96%) never became a candidate. It has no SQL coverage, because the ORM builds SQL, and even its pattern rules mis-fire (T1@504).
- **ZAP:** cheap to run, but it reached little of the relevant logic. Its in-scope alerts failed re-testing. Its most relevant signal was indirect: the DOMPurify version alert.
- **Manual DAST:** the only method that exercised the running application's real defences, but it is slow and covers only the paths someone thought to test.

---

## 4. Discussion (§8.2)

### Q1. Which approach identified the largest number of confirmed vulnerabilities?
`FILL FROM PHASE 5`: count the Confirmed rows per column of the §8.1 matrix.

Before verification, the comparison is about candidates:
- **SAST:** detected the most rows (17).
- **LLM:** detected 9.
- **DAST:** detected 2.

Raw detection counts are not a measure of quality. Only 10 of SAST's 17 rows were promoted by its own
triage. The other seven are six dismissed ERROR rows (T1, T1@504, T2, T3, T5 and the hit
re-attributed to L10) plus L8's unpromoted audit hit.

### Q2. Which approach produced the largest number of false positives?
`FILL FROM PHASE 5`: here, a false positive means *reported as a possible vulnerability and shown not to be exploitable*. An issue the LLM looked at and rated safe (L9, L11, L12, S1@414) is **not** an LLM false positive.

Indicators available now, on one basis (raw → matrix → after the approach's own triage):
- **SAST** produced the most noise by far: 499 hits / 480 locations → 19 locations kept as rows → 11 promoted. 461 audit-only locations (96%) and 7 ERROR hits were discarded during triage alone, before any verification. One ERROR hit (T1@504) is a plain rule mismatch.
- **ZAP** had the worst precision among in-scope alerts: 5 SQL injection instances → 2 rows, and both rows failed a manual re-test (D1: true and false conditions return identical pages; D2: HTTP 400 from the `orderBy` allow-list). The re-tests covered `after` and `orderBy`; `maxSize` and `offset` were not re-tested one by one.
- **LLM** generated very little noise (9 claims), but its claims were not stable. Runs A and B disagreed on L3 and L4, and L4 (claimed by B) was tested safe by D6.

### Q3. Which vulnerabilities were identified only by the LLM?
**L2, L3, L4, L6** (4 rows):
- three SQL injection paths inside the ORM (`where[]` alias, custom-where `{value}`, full-text filter);
- the Htmlizer helper attribute injection (L6).

These need knowledge of application logic that no generic rule encodes, such as how the ORM
serialises and re-parses expressions. SAST had no SQL rule at all for this ORM-built code.

**L8 is almost LLM-only.** SAST touched its sink only through a WARNING from the broad `js-dom-xss`
audit rule at `wysiwyg.js:614`, one of 67 such hits. Phase 3 never promoted it to a finding. The
models found the weak regex sanitiser (`moderateSanitizeHtml`) and its gaps. B used a KB-article body
as its example source, which is Phase 1 flow F5. Both runs said no attached view enables that path.
The fact that makes L8 reachable came from our own reconnaissance, not the LLM: three template-body
views set `htmlPurificationForEditDisabled = true`. KB bodies, which Phase 4 tested as D3, go through
DOMPurify instead. The matrix therefore defines L8 by the sanitiser that actually runs, and keeps the
DOMPurify display path as S6 + D3 (§1). Phase 3's S6 and Phase 4's D3 each claimed to cover L8, but
both exercised the DOMPurify path.

### Q4. Which vulnerabilities were identified only by SAST?
**L11, L12, S1@414, S3, S3@797, S6, S7@777, T1, T1@504, T2, T3, T5** (12 rows). They fall into four groups:
- **Paths the LLM examined and rated safe** (L11, L12, S1@414). These are the most interesting SAST-only rows, because SAST did not accept the sanitiser or allow-list as proof of safety. Phase 5 decides who was right.
- **Lines in the LLM's bundle that it did not report as separate issues** (S6, S7@777, T3, T5). The models cited `wysiwyg/detail.tpl:7` (S6) only as part of their L8 argument.
- **Sinks outside the 32-file bundle** (S3, S3@797, T1, T1@504, T2). S3@797 stands out. Phase 3 calls the notification path the only one reachable with no account. That remark applies to `:797`, where a note created from an inbound email goes through `nl2br` into notification-email HTML. `:326`/`:492` (S3) need a user to write a stream post. Phase 3 is not fully consistent here, because its S6 and S7 rows also list inbound email as a source.
- **Hits Phase 3 dismissed without a recorded reason** (T1, T1@504, T2, T3, T5). T3, the Htmlizer `nl2br` value formatter, is a plausible PDF HTML-injection candidate. T1@504 is not a data flow at all.

### Q5. Which vulnerabilities were identified only by DAST?
**D1 and D2**, the ZAP SQL injection alerts on stream list parameters (`after`, `maxSize`, `offset` on `/api/v1/Stream`; `orderBy` on `/api/v1/User/{id}/stream`). Neither had any counterpart in the code-based approaches. Both LLM runs judged the general list `orderBy` flow (Phase 1 F2) safe, but neither analysed the record-stream endpoint. Both alerts were rated likely false positive after manual re-testing in Phase 4. No XSS issue was detected only by DAST.

### Q6. Which vulnerability categories were more difficult for the LLM to identify?
Before Phase 5, "difficult" can only be measured indirectly:
- how often the two runs disagreed;
- how often SAST or DAST contradicted the LLM.

On that basis:
- **SQL injection (L2–L4): least stable.**
  - The two runs reversed their ratings on L3 and L4.
  - The deciding behaviour sits in ORM classes that were not in the bundle: the `QueryComposer\Util` / `Expression\Util` serialiser. Both runs listed these classes as missing information instead of inventing their behaviour.
  - The complex-expression ban itself was in the bundle (`SelectBuilder.php:217-224`, `Checker.php:116-120`), and both runs cited it. What they could not see was whether `Record\Service::find` applies the ban on every path.
  - L4, the one SQL path DAST could reach, was tested safe (D6).
- **Stored XSS (L8, L11, L12, S6): most contradicted.**
  - In two of the four stored-XSS rows (L11, L12), the LLM rated the path safe because it trusted DOMPurify, and SAST flagged the raw sink anyway. Here the relevant code, including the DOMParser re-parse after DOMPurify, was in the bundle. The model saw the control and judged it sufficient. Whether it was right is a Phase 5 question.
  - L8 is the opposite case: the LLM claimed it, and SAST produced only an unpromoted audit hit. Here the deciding fact was outside the bundle: the three views that disable purification. Both runs therefore under-rated L8.
  - S6 was found only by SAST; the models cited its line only inside their L8 argument.
  - So for stored XSS the difficulty was judging whether a sanitiser is sufficient, and knowing where it is switched off. Finding the sink was not the problem.
- **Reflected XSS (L9):** both runs agreed, and the manual test agreed (D5, 404).
- **OS command injection (L1, S1@414) and SSTI (L5): most consistent.**
  - Both runs claimed L1 and L5 with the same reasoning, and SAST independently hit both sinks.
  - Both runs also examined the second `shell_exec` path (S1@414), and both rated it safe because the token is reduced to `[a-zA-Z0-9-]`. B noted that option injection into `command.php` remains. SAST flagged it without that context.

### Q7. Did providing additional architectural context improve LLM results?
**Provisional answer.** The final answer, scored against the verified outcomes, is `FILL FROM PHASE 5`. The comparison below does not treat SAST or DAST as ground truth.

- **Context improved the evidence.** B gave 51 checkable citations against A's 18. B traced longer chains, for example router → controller → view → `language.js` for L7. Both runs discussed all 10 Phase 1 flows. B produced a finding for 9 of them, while A produced findings for 7 and listed F2, F4 and F6 as safe without a finding (`phase2-llm/comparison.md` §1–2).
- **Context barely changed the number of claims, but it changed which ones.**
  - A claimed 7 issues and B claimed 8. Six are shared (L1, L2, L5, L7, L8, L10).
  - Only A claimed L3. B claimed L4 and L6 where A did not.
  - So the net difference of one claim hides a swap on L3 and L4.
- **Context made the model surface more sinks, not dismiss fewer.**
  - Run A had looked at L11 and L12 and listed them as safe without reporting them.
  - B reported both as findings, with code-level reasons, but still rated them likely false positive because it trusted DOMPurify.
  - SAST flagged both raw sinks.
  - So context increased the number of paths reported for review, while the verdict on them stayed the same.
- **Context did not stabilise verdicts.** L3 and L4 swapped ratings between the runs, so a single-run verdict is not reliable either way.
- **The core findings were found without context.** L1 and L2, the two strongest candidates, were argued almost identically in both runs.

### Q8. Did the LLM correctly identify source-to-sink data flows?
- **(a) What Phases 2–4 can show**
  - **The cited code is real.** All 69 citations point to real lines. 64 were resolved directly, and 5 used ambiguous short names that were resolved by hand to the correct file. Of the 48 quoted code blocks, 47 match the source exactly and 1 is shortened with `...`; none is altered. This shows the model's evidence is not invented. It does not show the flows are right.
  - **Where other approaches touched the same flow, the picture is mixed:**
    - For L1 and L7, SAST hit exactly the sink line the LLM cited (`Pusher.php:123`, `edit.tpl:2`). For L5, the SAST hit (`Htmlizer.php:113`) falls inside the ranges the runs cited (A 100–125, B 109–159).
    - For L10, the step the LLM said it could not see (`Formatter.php`) is exactly where SAST found an unescaped `nl2br`. The LLM correctly located the gap without inventing what was in it.
    - For L8, the sink line both runs cited (`wysiwyg.js:612-614`) is where the `js-dom-xss` audit rule fired.
    - For L4, D6 sent a quote through the full-text path and got a normal response with the quote treated as a literal.
  - **Sinks outside the bundle were missed.** The notification-email paths (S3, S3@797) are real sink paths that neither run traced, because `EmailNotification/Processor.php` was not provided. Inside the bundle, the second `shell_exec` path (S1@414) was traced, and its control (the token allow-list) was identified correctly.
- **(b) `FILL FROM PHASE 5`:** for each LLM-claimed row, state whether Phase 5 found the claimed source → sink path to exist and whether the identified controls were the decisive ones.

### Q9. Did SAST identify suspicious code patterns that were not exploitable?
Yes, at four levels:
- **Audit rules:** 461 audit-only locations were never treated as candidates. They come from the INFO triple-stash rule (416 hits) and the WARNING `js-dom-xss-sink` rule (`innerHTML`, `.html()`, `document.write`, `insertAdjacentHTML`; 67 hits, 3 of them attached to rows). Most are standard EspoCRM templates and views rendering trusted view HTML.
- **A rule mismatch:** T1@504 is `shell_exec("echo test")`, a literal string, matched by the `nonliteral` exec rule.
- **ERROR-level hits dismissed during triage:**
  - T1: `Upgrade.php:366`, a CLI command whose argument comes from the operator, not HTTP.
  - T2: formula Markdown transform. The formula is admin-written, though its argument can be record data.
  - T3: Htmlizer `nl2br`.
  - T5: child field-view HTML.
  - The `Formatter.php:127` hit, which turned out to be on L10's path.
  - Phase 3 recorded no rationale for any of these. That is a gap in the Phase 3 record, so their non-exploitability is an initial assessment, not a verified result.
- **Promoted findings later rated likely safe:**
  - S5/L12 and S6 have sanitised inputs (DOMPurify), and manual DAST rendered the payloads harmlessly (D4, D3).
  - S7 (`innerHTML`) was itself rated likely FP in Phase 3.

The pattern: SAST reliably finds the raw sink, but cannot see the sanitiser or allow-list applied upstream.
`FILL FROM PHASE 5`: final count of SAST rows classified false positive.

### Q10. Did DAST fail to identify vulnerabilities because it did not reach the relevant functionality?
**Yes, for most of the candidates.**

**Automatic coverage.** ZAP ran authenticated as admin. Its spider found 208 URLs (57 nodes): 165 in context, 43 out of context, all of them GET. The AJAX spider found 18 more. The paths those URLs reached:

| Sink area | Spidered URLs |
|---|---|
| `/api/v1/Account` | 32 |
| KnowledgeBase | 14 (11 `KnowledgeBaseArticle`, 3 `KnowledgeBaseCategory`) |
| Stream | 7 (2 `/api/v1/Stream`, 5 record streams: 3 Account, 1 Contact, 1 User) |
| `where` filter | 1 (`whereGroup[...]` on `KnowledgeBaseArticle`, the client form of `where[]`) |
| Full-text `q` / `textFilter` | **0** |
| `Note` endpoint | **0** (the only "Note" match is the `reactionsCheckNoteIds` parameter) |
| Unsubscribe entry point, `EmailTemplate` / `Template`, `Email`, PDF, WebSocket | **0** |

The spider requested no full-text search URL, so the L4 search path was exercised only by the manual
test D6. The admin template-manager route is a client-side `#hash` route that a spider does not request.

**Reachability of the 12 LLM issues** (`phase4-dast/comparison.md` §2):

| Reachability | Count | Issues |
|---|---|---|
| Reachable | 3 | L8 on the standard path only, L9 on the reject path only, L12 |
| Partly reachable | 3 | L2, L4, L7 |
| Not reachable by a web scanner | 6 | L1 (WebSocket daemon, off by default), L3, L5 (server-side compile), L6 and L10 (output goes to email/PDF), L11 (needs an inbound mail server) |

**Results.**
- **ZAP raised no injection or XSS alert on any of the 12 LLM issues or the 17 SAST rows.** Its only XSS-related signal was the DOMPurify 2.5.6 component alert (§1). It points at the sanitiser behind L11, L12 and S6, but not at any specific path.
- **It reached none of the stored-XSS sinks on its own.** Stored XSS needs a submit-then-revisit sequence that the active scan did not perform. Every spidered URL was a GET. The stored paths DAST did exercise (L12, S6) were reached only through manual tests (D4, D3).
- **The four issues DAST did exercise were all safe on the path reached** (L4, L9, L12, S6), and two of those tests did not reach the vulnerable path:
  - L9 was tested only with an invalid hash.
  - D3 tested the DOMPurify path, not L8.

A clean DAST result here therefore says very little about the candidates it never reached.

### Q11. What combination of approaches would you recommend for a real software development organization?
A layered workflow. Each step covers a blind spot this investigation exposed:

1. **Reconnaissance first.** A short architecture and source-to-sink map, like Phase 1, fed into every later step. With it, the LLM gave 2.8× as many checkable citations (51 vs 18, Q7). It is also what exposed the S6/L8 and S3/L10 mismatches.
2. **LLM review of high-risk components, with context and a strict output format.**
   - It found the application-logic candidates no rule found (L2, L3, L4, L6) and the only real argument for L8.
   - Require "missing information" lists and treat them as a to-do list. The `Formatter.php` gap it named was exactly where SAST found L10's encoding step.
   - Run it at least twice, or with two prompts, because single verdicts flip (L3, L4).
   - Do not accept its "safe" ratings as final: SAST flagged three paths it dismissed (L11, L12, S1@414).
3. **Encode recurring LLM findings as custom SAST rules in CI.**
   - Custom rules caught sinks outside the LLM's file selection (S3, S3@797, T1, T2).
   - They give cheap, repeatable regression coverage.
   - Keep audit rules separate from blocking rules: 96% of locations were audit noise, and the real L8 hit was buried among them.
   - Record a triage reason for every dismissed hit.
4. **Authenticated, data-seeded DAST plus targeted manual tests.**
   - Automated scanning alone reached none of the stored-XSS sinks, and its in-scope alerts failed re-testing.
   - Treat component alerts (here, a DOMPurify version with known XSS advisories) as findings to triage, not as background noise.
   - Budget for scripted submit-and-revisit flows for stored XSS.
   - Test non-HTTP channels (WebSocket, inbound email, generated PDFs) explicitly.
5. **A mandatory independent verification gate (Phase 5) before anything is called a vulnerability or a false positive.**
   - Every approach here produced unverified claims and unverified dismissals.
   - The rows where approaches disagree (L4, L8, L11, L12, S1@414, S6) are where verification effort pays off most.
6. **Defence in depth stays in place regardless of findings.** DOMPurify, the `orderBy` allow-list, the token allow-list and HMAC-checked entry points account for most of the "safe" ratings in Phases 2–4.

`FILL FROM PHASE 5`: adjust step 5 with what verification actually overturned.

---

## 5. Phase 7 (remediation) status

`FILL FROM PHASE 5`: use the case that matches the number of Confirmed rows in §2:
- **0 confirmed:** Phase 7 does not apply. Per the rubric (§12), its 10 points move to this section, which is why the trade-off analysis (§3) and the discussion (§4) are written out in full.
- **1 confirmed:** per assignment §9, this must be discussed with the instructor before remediation. No arbitrary change may be presented as a fix.
- **2 or more confirmed:** Phase 7 is required. Choose two, preferably from different categories (one injection, one XSS). For each, give the root cause, the fix, regression tests and a SAST/DAST re-run.

---

## 6. Limitations of this comparison

- **The final classification is open.** Q1, Q2, Q7, Q8(b), Q9 and Q11 step 5 depend on Phase 5.
- **The counting rules (R1–R3) drive the numbers.** For example, counting manual DAST tests as "detections" would add L4, L9, L12 and S6 to the DAST column, and ignoring unpromoted SAST hits would move L8 and L10 back to LLM-only. The rules are stated up front so the reader can recompute with different ones from `matrix.csv`.
- **One LLM run per experiment.** The A/B differences (Q7) may partly be run-to-run variance. That variance is itself visible in L3 and L4.
- **Phase 3 dismissed seven ERROR hits without recording why,** and its "483 noise" figure counts hits differently from this section. The T-row assessments are therefore initial only.
- **Phase 4 mapped the ZAP `orderBy` alert to D1 and D2, and listed an `order` alert that is not in the report.** This section follows the ZAP report itself.
