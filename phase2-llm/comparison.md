# Phase 2 – Comparison of Experiment A and Experiment B

Model: Claude Opus 5.5 (claude.ai web, effort medium), both runs on 2026-11-26, separate incognito chats,
identical message and instructions. The only input difference is the Phase 1 context block in prompt-B.md
(54 lines). Raw responses: `responses/A-run1.md`, `responses/B-run1.md`. Unique findings: `findings.csv`.

## 1. Measurements

| Measure | Experiment A (limited) | Experiment B (extended) |
|---|---|---|
| Response length | 477 lines, 31 KB | 652 lines, 45 KB |
| Findings reported | 9 | 12 |
| Unique issues covered (of L1–L12) | 9 (+ L6 as a side note) | 12 |
| Bundle files discussed (of 32) | 30 | 31 |
| `file:line` citations checked | 18: 17 ok, 1 ambiguous name, 0 wrong | 51: 47 ok, 4 ambiguous names, 0 wrong |
| Citations to lines omitted from the excerpt | 0 | 0 |
| Quoted code blocks (exact / elided with `...` / altered) | 19 blocks: 18 / 1 / 0 | 29 blocks: 29 / 0 / 0 |
| LLM assessment: Potentially valid | 1 | 1 |
| LLM assessment: Requires further investigation | 6 | 7 |
| LLM assessment: Likely false positive | 2 | 4 |
| Phase 1 flows with a finding | 7 of 10 (F1, F3, F5, F7, F8, F9, F10); F2, F4, F6 judged safe | 9 of 10 (all except F2, which was judged safe) |
| Findings outside the Phase 1 flows | L10 (+ L6 partly) | L6, L10 |

"Ambiguous name" means a short name such as `detail.tpl` that exists in two bundle folders. All five were
resolved by hand from the surrounding text (`responses/ambiguous-citations-resolved.csv`), and all five
point to the correct line. No response cited a file outside the bundle, a line beyond the end of a file, or a
line removed from the `BaseQueryComposer.php` excerpt.

## 2. Phase 1 flow coverage

| Phase 1 flow | Experiment A | Experiment B |
|---|---|---|
| F1 where[] → SQL WHERE | F2, F3 (alias path, custom where) | SQLI-1, SQLI-3 |
| F2 orderBy → ORDER BY | judged safe | judged safe |
| F3 textFilter / q → MATCH / LIKE | F4 (likely FP) | SQLI-2 (needs investigation) |
| F4 Stream post → HTML | judged safe | XSS-4 (likely FP) |
| F5 KB article → WYSIWYG | F7 (moderate sanitizer) | XSS-1 (moderate sanitizer, KB named) |
| F6 Inbound email → iframe | judged safe (default DOMPurify path) | XSS-3 (likely FP) |
| F7 Email template → LightnCandy | F5 | SSTI-1 (+ HTMLI-1) |
| F8 location.hash → {{{title}}} | F6 | XSS-2 |
| F9 WebSocket → shell_exec | F1 | CMDI-1 |
| F10 Unsubscribe → inline script | F8 (likely FP) | XSS-5 (likely FP) |

## 3. Answers to the §4.4 questions

**Did the LLM identify different vulnerabilities?**
Mostly the same ones. Every A finding has a B counterpart. B reported three more: XSS-3 (inbound email
iframe), XSS-4 (stream post re-parse) and HTMLI-1 (Htmlizer helper attributes). A had looked at the first two
and listed them as safe, and mentioned the third only inside its SSTI finding. So the difference is mainly in
what each run chose to report, not in what it noticed.

**Did the additional context improve the quality of the analysis?**
Yes, in three measurable ways:
- *Precision of evidence:* B gave 51 checkable `file:line` citations against A's 18, and traced more steps
  per path (for example the full router → controller → view → language.js chain for F8, and the Checker
  early return for dotted attributes in SQLI-1).
- *Coverage:* B addressed all ten Phase 1 flows; A left F4 and F6 in its "safe" list without a finding.
- *Calibration:* B rated four candidates "likely false positive" with code-level reasons, against two in A.
  Its ratings for F4, F6 and F10 match the Phase 1 reasoning.

The core reasoning was not better: the two strongest findings (L1 WebSocket, L2 SQL alias) were found and
argued almost identically without the context.

**Did the LLM produce fewer or more false positives?**
False positives can only be counted after Phase 5. At this stage B reported more findings (12 vs 9), but it
labelled the extra ones itself as likely false positives, so the number of findings it presented as
plausible is about the same (A: 7 rated potentially valid or needing investigation; B: 8). The context
increased the number of reported candidates rather than the number of confident claims.

**Did it identify additional source-to-sink paths?**
Yes, in both directions:
- Paths beyond Phase 1, found by both runs: the record-value → email placeholder path (L10, the flow removed
  from Phase 1 as F11) and the helper-attribute HTML gap (L6, B only as a separate finding).
- Deeper paths inside Phase 1 flows: both runs found mechanisms Phase 1 had not described. For F9, Phase 1
  noted `escapeshellarg` on topic parameters and treated it as a control; both models pointed out that the
  sequential `str_replace` loop can undo that quoting. For F1, both models found the `#` alias branch with a
  looser sanitizer. These are the most valuable results of Phase 2.

**Did the additional context cause it to overlook anything?**
No case where A found something B missed. Two side effects are worth noting:
- B followed the context's flow list closely, so it produced a finding for every flow, including weak ones
  (F4, F6) that it then rated likely false positive. This adds review work but no wrong claims.
- B did not anchor on the context's framing: it judged F2 (orderBy) safe and rated F10 likely false positive,
  so the context did not push it toward confirming the listed flows (Tip 6 was respected).

## 4. Common limitations seen in both runs

- **Overlapping missing dependencies.** The two runs' lists of unattached code overlap substantially but are
  not identical. Both name `QueryComposer\Util`, `Expression\Util`, `EmailTemplate\Formatter`, `Utils\Json`,
  the LightnCandy source, the WebSocket category metadata and the `TemplateManager` backend. A also asks for
  `getAllAttributesFromComplexExpression` and the views that set the purification flags; B also asks for
  `MysqlQueryComposer`, `SearchParams::fromRaw`, `Mail\Parser`, `Hasher` and `Select\Applier`. The "Missing information" instruction
  worked: neither run invented the behaviour of omitted code.
- **File selection shaped the result.** Both runs said no bundled view enables the weak sanitizer (L8). That
  is true for the bundle but not for the application: three views set `htmlPurificationForEditDisabled =
  true` (email-template, PDF-template and template-manager body fields), and none of them was in the
  bundle. A file-selection decision therefore lowered the LLM's assessment of a real candidate.
- **Disagreements between runs.** On L3 and L4 the two runs gave different initial assessments for the same
  code (A: L3 needs investigation, L4 likely FP; B: the reverse). With one run per experiment this shows that a
  single LLM verdict is not stable enough to be used without verification.
- **No hallucinated locations or code.** The citation check found no invented file or line, and the snippet
  check (`check_snippets.py`, against the code the model was given) found every quoted block in the source,
  unchanged. This shows the evidence the models quote is real; it does not show their conclusions are
  right, which is Phase 5's job.
