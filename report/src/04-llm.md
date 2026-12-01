# 4. LLM-Based Vulnerability Discovery {#s4}

<div class="box key"><p><span class="tag t-tool">TOOL OUTPUT</span> This section reports what the LLM produced and our <i>initial</i> classification of it. No finding here is a confirmed vulnerability; the verdicts are in §7. All Phase 2 material is in <code>phase2-llm/</code>.</p></div>

## 4.1 LLM Configuration {#s4-1}

| Item | Description |
|---|---|
| LLM provider | Anthropic |
| Model | Claude Opus 5.5 (the name shown in the model picker) |
| Version / release | Claude Opus 5.5, API model string `claude-opus-5-5` (reliable knowledge cutoff: end of June 2026) |
| Date of analysis | 2026-11-26. Experiment A started at 17:46 and Experiment B at 17:53, Asia/Jerusalem (UTC+02:00). |
| Relevant settings | claude.ai web client, effort **medium** (set in the client). Each experiment ran in a **new incognito chat**, with no project and no memory. The prompt was attached as a file, with the same one-line message in both chats: *"The attached file contains your complete instructions and the source code to review. Read the whole file and follow the instructions in it."* Neither answer was cut off or continued. The two experiments differed only in the context block. |

**Input size.** Both experiments received the same 32 source files (Appendix A.3). The files were taken from the pinned commit with `git show`, and every line is prefixed with its original line number. One large file, `BaseQueryComposer.php`, was sent as an excerpt: 1,645 of its 3,743 lines, made of whole functions, with every omitted block marked `... lines X-Y omitted ...`.

**Prompt design** (assignment §4.2 and §4.3). The shared instructions (`prompts/shared.md`, Appendix A.1) contain every part of the recommended prompt structure:

| §4.2 part | How the prompt implements it |
|---|---|
| A. Role | "experienced application security researcher performing a source-code security review … separate what the code proves from what you suspect" |
| B. Application context | Name, version and commit; PHP REST API, MariaDB, JavaScript SPA; how excerpts and line numbers work. Experiment B adds the Phase 1 architecture, inputs and flows. |
| C. Scope | SQL and NoSQL injection, OS command injection, other interpreter injection (SSTI, LDAP, XPath), and reflected, stored and DOM XSS. It **explicitly excludes** authentication, authorization, access control, IDOR, CSRF, DoS, configuration and dependency issues. |
| D. Analysis requirements | The 7 required steps: inputs, tracing, sinks, controls, influence on structure, candidate vs. pattern, and what is needed to verify. Plus: "Do not invent files, functions, line numbers or call paths". |
| E. Output format | A summary table, then for each finding every field §4.2 E requires, plus **Missing information** and a one-sentence initial assessment. "Do not label any finding as confirmed." |

The prompt also follows the §4.3 tips:

- **Tip 1:** we sent 32 selected files, not the whole repository.
- **Tip 2:** Experiment B adds architectural context.
- **Tips 3 and 4:** the prompt requires a source-to-sink path and exact `file:line` citations. Every citation and every quoted snippet was then checked against the commit.
- **Tip 5:** the prompt asks the model to judge the existing controls.
- **Tip 6:** the Experiment B context describes the flows *without* verdict labels.
- **Tip 7:** the exact prompts and the full responses are preserved (Appendices A and B).

## 4.2 Experiment A – Limited Context {#s4-2}

- **Exact prompt:** `prompts/prompt-A.md` = `shared.md` (reproduced in full in Appendix A.1), followed by the source bundle `bundle.md` (the 32 files, 549 KB, generated). The full prompt file is included as a separate file in the submission ZIP, at `phase2-llm/prompts/prompt-A.md`.
- **Files provided:** the 32 files in Appendix A.3: the search, select and ORM path, the Stream controller, the email template processor and Htmlizer, the email importer, the WebSocket `Pusher.php`, the unsubscribe entry point and `ActionRenderer`, and the client view helper, router, wysiwyg, stream-post and template-manager views and templates.
- **LLM response:** `responses/A-run1.md` (477 lines, 31 KB), reproduced unedited in Appendix B.1.
- **Findings identified:** 9.

| A-ID | Type (as reported) | LLM's initial assessment | Unique ID |
|---|---|---|---|
| F1 | OS command injection (WebSocket access check) | Potentially valid | L1 |
| F2 | SQL injection (complex-expression `#` alias) | Requires further investigation | L2 |
| F3 | SQL / ORM-expression injection (custom where `{value}`) | Requires further investigation | L3 |
| F4 | SQL injection (full-text serialization) | Likely false positive | L4 |
| F5 | Server-side template injection (LightnCandy). The Htmlizer helper attribute gap (L6) appears only as a side note here. | Requires further investigation | L5 (+ L6) |
| F6 | DOM-based XSS / HTML injection (`{{{title}}}`) | Requires further investigation | L7 |
| F7 | Stored XSS (weak regex sanitizer) | Requires further investigation | L8 |
| F8 | Reflected XSS (unsubscribe) | Likely false positive | L9 |
| F9 | Stored HTML injection in generated email | Requires further investigation | L10 |

- **Initial observations:**
    - Experiment A found the two mechanisms that later turned out to matter most, *without* any architectural context. One is the sequential `str_replace` that undoes `escapeshellarg` (L1). The other is the `#`-alias branch with a looser sanitizer (L2).
    - It looked at the stream post (F4) and inbound email (F6) paths and listed them as *safe* without reporting a finding.
    - All 18 of its parseable `file:line` citations were real lines (17 correct, plus 1 ambiguous short name that we resolved by hand). Of its 19 quoted code blocks, 18 match the code exactly and 1 is shortened with `...`.
    - It honestly listed what it could not see, such as `QueryComposer\Util`, `EmailTemplate\Formatter`, `Utils\Json`, the LightnCandy source and the WebSocket metadata.

## 4.3 Experiment B – Extended Context {#s4-3}

- **Exact prompt:** `prompts/prompt-B.md` = `shared.md` + a heading "Additional application context (from reconnaissance)" + `context-B.md` + the same `bundle.md`. The instructions and files are identical to A.
- **Additional context provided:** the Phase 1 results, condensed without verdict labels: the architecture, the 15 inputs, the 10 flows F1–F10 with their known controls, and the components. Reproduced verbatim:

@@pre phase2-llm/prompts/context-B.md

- **LLM response:** `responses/B-run1.md` (652 lines, 45 KB), reproduced unedited in Appendix B.2.
- **Findings identified:** 12.

| B-ID | Type (as reported) | LLM's initial assessment | Unique ID |
|---|---|---|---|
| CMDI-1 | OS command injection (WebSocket access check) | Potentially valid | L1 |
| SQLI-1 | SQL injection (complex-expression `#` alias) | Requires further investigation | L2 |
| SQLI-3 | SQL / ORM-expression injection (custom where) | Likely false positive | L3 |
| SQLI-2 | SQL injection (full-text filter) | Requires further investigation | L4 |
| SSTI-1 | Server-side template injection (LightnCandy) | Requires further investigation | L5 |
| HTMLI-1 | HTML injection through Htmlizer helper attributes | Requires further investigation | L6 |
| XSS-2 | DOM-based XSS / HTML injection (`{{{title}}}`) | Requires further investigation | L7 |
| XSS-1 | Stored XSS (weak regex sanitizer) | Requires further investigation | L8 |
| XSS-5 | Reflected XSS (unsubscribe) | Likely false positive | L9 |
| HTMLI-2 | HTML / placeholder injection in outgoing email | Requires further investigation | L10 |
| XSS-3 | Stored XSS (inbound email in a same-origin iframe) | Likely false positive | L11 |
| XSS-4 | Stored XSS (stream post re-parse) | Likely false positive | L12 |

- **Initial observations:**
    - B produced a finding for **every** Phase 1 flow except F2 (`orderBy`), which it judged safe.
    - B traced longer chains. For example, it followed the full router → controller → view → `language.js` fallback for L7, and found the Checker's early return for dotted attributes in L2.
    - B gave 51 checkable citations (47 correct, 4 ambiguous short names resolved by hand, 0 wrong). All 29 of its quoted code blocks match the code exactly.
    - B did not simply adopt the context's framing: it rated F10 (L9) *likely false positive* and judged F2 safe.

## 4.4 Comparison {#s4-4}

| Measure | Experiment A (limited) | Experiment B (extended) |
|---|---|---|
| Response length | 477 lines, 31 KB | 652 lines, 45 KB |
| Findings reported | 9 | 12 |
| Bundle files discussed (of 32) | 30 | 31 |
| `file:line` citations checked | 18: 17 correct, 1 ambiguous name, **0 wrong** | 51: 47 correct, 4 ambiguous names, **0 wrong** |
| Citations of lines that were omitted from the excerpt | 0 | 0 |
| Quoted code blocks (exact / shortened with `...` / altered) | 19: 18 / 1 / 0 | 29: 29 / 0 / 0 |
| LLM assessment: Potentially valid / Requires investigation / Likely FP | 1 / 6 / 2 | 1 / 7 / 4 |
| Phase 1 flows with a finding | 7 of 10 (F2, F4 and F6 judged safe) | 9 of 10 (F2 judged safe) |
| Findings outside the Phase 1 flows | L10 (+ L6 as a side note) | L6, L10 |
| *Scored against the Phase 5 verdicts:* claims confirmed / false positive / unconfirmed | 3 / 3 / 1 | 3 / 3 / 2 |

The last row scores what each run *claimed*, meaning findings rated "Potentially valid" or "Requires further investigation". It does not count the findings a run itself rated likely false positive.

**Did the LLM identify different vulnerabilities?** Mostly the same ones. Every A finding has a B counterpart. B reported three more: L11 (inbound email iframe), L12 (stream post) and L6 (helper attributes). A had *looked at* the first two and listed them as safe, and it mentioned the third inside its SSTI finding. So the difference is mainly in what each run chose to report, not in what it noticed.

**Did the additional context improve the quality of the analysis?** It improved the **evidence**, the **coverage** and the **calibration**:

- **Evidence:** 51 against 18 checkable citations, and longer traced chains.
- **Coverage:** B addressed all ten Phase 1 flows.
- **Calibration:** B rated four candidates *likely false positive*, each with a code-level reason, and Phase 5 agreed with all four (L3, L9, L11, L12).

The **core reasoning did not improve**. The two strongest Phase 2 findings, L1 and L2, were argued almost identically without the context, and both runs ended with exactly 3 confirmed claims (L1, L7, L10).

**Did the LLM produce fewer or more false positives?** B reported more findings (12 against 9), but it labelled the extra ones itself as likely false positives. The number of claims that later proved false is the same, 3 in each run (A: L2, L3, L8; B: L2, L4, L8). The context increased the number of reported *candidates*, not the number of confident wrong claims.

**Did it identify additional source-to-sink paths?** Yes, in both directions:

- **Paths beyond Phase 1, found by both runs.** The record-value → email-placeholder path (L10) is the flow Phase 1 had removed. **It became one of the three confirmed findings.** The helper-attribute gap (L6) is the second.
- **Deeper paths inside Phase 1 flows.** For F9, Phase 1 had treated `escapeshellarg` as the control; **both** models showed that the sequential `str_replace` undoes it (L1, later confirmed). For F1, both found the `#` alias branch (L2). These were the most valuable results of Phase 2.

**Did the additional context cause it to overlook anything?** We found no case where A reported something that B missed. B followed the context's flow list closely, so it produced a finding even for weak flows (F4, F6), which it then rated likely false positive. This added review work, but no wrong claims.

**Common limitations of both runs:**

- **The file selection shaped the result (L8).** Both runs said no attached view enables the weak sanitizer. That was true for the bundle, but not for the application: three views outside the bundle set `htmlPurificationForEditDisabled = true`.
- **Run-to-run instability.** A and B rated L3 and L4 in opposite directions.
- **No hallucinated evidence.** No citation pointed to a file outside the bundle, a line beyond the end of a file, or an omitted line, and no quoted block was altered.

## 4.5 LLM Findings Table {#s4-5}

These are the consolidated unique findings of both experiments (`phase2-llm/findings.csv`). The *initial assessment* is our Phase 2 classification. Where it differs from the models' own rating, the reason is in `findings.csv`; for example, L8 was raised to *Potentially valid* because of evidence from our reconnaissance outside the bundle.

@@csv phase2-llm/findings.csv | unique_id:ID | vulnerability_type:Vulnerability type | file_and_line:File and line | source:Source | sink:Sink | llm_explanation:LLM explanation | reported_in:Reported in | initial_assessment:Initial assessment
