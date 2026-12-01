# Phase 4 – DAST (OWASP ZAP) compared with the LLM (Phase 2) and SAST (Phase 3) findings

**Tool:** OWASP ZAP 2.17.0, run through its browser against the running application (`dast-config.md`).

**Scan:** Context on http://localhost:8080; traditional Spider and AJAX Spider; passive and active scan; manual verification in the Manual Request Editor.

**Date:** 2026-11-28 (scans and manual tests); the ZAP report was exported on 2026-11-29.

**SAST:** Semgrep Community Edition 1.186.0 (`../phase3-sast/comparison.md`).

**LLM:** Claude Opus 5.5, Experiments A and B (`../phase2-llm/comparison.md`).

**Target:** EspoCRM 9.0.0, Docker image espocrm/espocrm:9.0.0-apache, the same code analysed in all three methods.

**Input difference:** ZAP tested the running application as a black box over HTTP, authenticated as admin; SAST read the source code; the LLM read 32 selected files.

**Evidence:** raw output in `raw/` (the exported ZAP HTML report, Spider URLs, Sites tree, the alert lists, and the manual-verification screenshots); unique findings in `findings.csv`.


## 1. Measurements

| Measure | DAST (ZAP) | SAST (Semgrep, custom) | LLM (Phase 2) |
|---|---|---|---|
| What was analysed | Running app over HTTP, black-box, authenticated as admin | Whole repository, 4,143 files | 32 selected files |
| Coverage achieved | Spider 208 URLs / 57 nodes; AJAX Spider 18 URLs | 4,143 files scanned | 32 files read |
| In-scope findings | 6 (D1–D6) | 7 (S1–S7, after triage of 499 raw matches) | 9 (Exp. A) / 12 (Exp. B) |
| — found automatically by the tool | 2 (D1, D2; SQLi flagged by ZAP) | — (triaged from 499 matches) | — |
| — found / reached by manual testing | 4 (D3–D6) | — | — |
| Confirmed real vulnerabilities | 0 of 6 | 0 (candidates; confirmed in Phase 5) | to be decided per finding |
| Rated false positive / not exploitable | 6 of 6 | S7 likely FP; S3 potentially valid; rest need investigation | 2 of 9 (A) / 4 of 12 (B) |
| Phase 2 findings (L1–L12) reached / surfaced | 4 of 12, by manual tests (L4, L8, L9, L12) | 8 of 12 (L1, L5, L6, L7, L8, L10, L11, L12) | – |

## 2. Coverage of the Phase 2 findings by DAST

ZAP's automatic scan reported none of the 12 Phase 2 findings. DAST is black-box, so it can only reach what is exposed over HTTP at runtime. The table shows, for each finding, whether it was reachable and what DAST did.

| Phase 2 finding | Type | Reachable at runtime | How reached / why not | DAST result |
|---|---|---|---|---|
| L1 | OS command injection | No | WebSocket daemon off by default; needs a crafted subscribe message, not an HTTP request | Not tested |
| L2 | SQL injection | Partly | `where` params are live, but list `find()` uses `withStrictAccessControl` (bans complex expressions); active scan raised no SQLi | Not confirmed |
| L3 | SQL / ORM expression | No | Reachable only if entityDefs defines an expression-type custom `where` with `{value}`; not a direct parameter | Not confirmed |
| L4 | SQL injection (full-text) | Partly | `q` / `textFilter` are live; active scan on search raised no SQLi | Tested (D6): safe |
| L5 | SSTI | No | Needs a template-author editing an email template; server-side compile, invisible to the scanner | Not tested |
| L6 | HTML injection (email / PDF) | No | Output goes to an email client or PDF, not to an app page | Not tested |
| L7 | DOM-based XSS | Partly | Admin template-manager via URL fragment; value cannot contain `= & _`, CSP blocks inline script | Not confirmed |
| L8 | Stored XSS | Yes (standard path) | Tested the KB WYSIWYG field (D3); purification-disabled template bodies not tested | Standard path safe |
| L9 | Reflected XSS | Yes (reject path) | Tested unsubscribe with an invalid hash (D5); valid-hash path not reached | Invalid request rejected |
| L10 | HTML injection (email) | No | Output goes to an email client | Not tested |
| L11 | Stored XSS (inbound email) | No | Needs an inbound mail server delivering a crafted email | Not tested |
| L12 | Stored XSS | Yes | Tested the stream post (D4) | Safe (encoded as text) |

The findings fall into three groups by how DAST could treat them:
- **Reached and tested by hand** (L4, L8, L9, L12): the three web-facing stored / reflected XSS candidates (L8, L9, L12) and the Accounts search field (L4). Each was safe on the path DAST could reach (D3, D4, D5, D6).
- **Reachable area scanned, no finding** (L2, L3, L7): ZAP's active scan covered the list, search and admin parameters but raised no injection or XSS; strict access control, allow-lists and the CSP limit these paths.
- **Not reachable by an external scanner** (L1, L5, L6, L10, L11): the sink is a WebSocket daemon, a server-side template compile, or output delivered to an email client or PDF — none of which a black-box web scanner reaches.

**Summary.** Found automatically by ZAP: 0 of the 12. Reached and verified by hand: 4 (L4, L8, L9, L12),
all safe on the reachable path. ZAP's own SQL injection alerts on the Stream parameters were verified as
false positives (D1, D2). A clean or absent result is not proof of safety: the candidates DAST cannot
reach are decided by code review in Phase 5.

## 3. Manual verification notes (report §6, step 9)

Each candidate that could be reached at runtime was tested by hand in ZAP's Manual Request Editor, logged in as admin. The payloads and responses below are the evidence behind the D1–D6 rows in `findings.csv`; screenshots are in `raw/`.

### D1 — SQL injection, Stream `after` parameter (ZAP alert) → likely false positive
ZAP's active scan raised 5 SQL injection alert instances on stream-list parameters: `after`, `maxSize` (twice) and `offset` on `/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream` (as listed in `raw/2026-11-29-ZAP-Report-localhost.html`). It reported that the boolean conditions `AND 1=1--` and `AND 1=2--` produced different pages.
- Sent `after=2026-11-28 11:37:24 AND 1=1--` and the same with `AND 1=2--`.
- Both responses were identical: HTTP 200, Content-Length 87, same JSON body `{"total":-2,"list":[],...}`.
- The only value that changes between requests is the `reactionsCheckDate` timestamp, which is set by the server clock, not by the input. This is the difference ZAP measured during the scan.
A true condition and a false condition return the same data, so the input does not change the SQL logic. **Likely false positive.**

### D2 — SQL injection, Stream `orderBy` parameter → likely false positive
ZAP's `orderBy` instance was on `/api/v1/User/{id}/stream`; the hand test below used the same parameter on `/api/v1/Stream`, which goes through the same order allow-list.
- Sent `orderBy=number;SELECT 1--`.
- Response: HTTP 400 Bad Request, header `X-Status-Reason: Order by non-existing field`.
The input was rejected before any SQL was built. EspoCRM only allows `orderBy` to be an existing column name (an allow-list) with `ASC`/`DESC`. **Likely false positive.**

### D3 — Stored XSS, Knowledge Base WYSIWYG body (L8) → likely false positive
- Opened a Knowledge Base article, switched the editor to code view, and entered `<img src=x onerror=alert('XSS-KB')>`.
- Saved, reopened, and inspected the DOM.
- The value was stored and rendered as `<img src="x">` — the `onerror` handler was removed.
DOMPurify sanitizes the HTML on the standard article path and strips event handlers. L8 was only a concern if `htmlPurificationDisabled` is set, which this field does not set. **Likely false positive** (the purification-disabled template path that L8 flags was not tested — see §6).

### D4 — Stored XSS, stream post (L12) → likely false positive
- Posted `<img src=x onerror=alert('XSS-test')>` to an Account's stream.
- The post was displayed as encoded text; the markup was shown literally and no script ran.
The stream post is encoded before display, so it cannot break out into the HTML context. **Likely false positive.**

### D5 — Reflected XSS, Unsubscribe entry point (L9) → likely false positive
- Requested the unsubscribe page with a payload in the `id` parameter and an invalid `hash`.
- Response: HTTP 404 Page Not Found; the payload was never written into the page.
The entry point verifies the hash before rendering anything. An attacker cannot forge a valid hash for an arbitrary address, so the input never reaches the HTML or script context. **Likely false positive** (the valid-hash reflection path was not reached — see §6).

### D6 — SQL injection, Accounts search `q` parameter (L4 / L2) → likely false positive
Tested the global Accounts search by hand, since an automated scanner can miss a search field.
- Baseline `q=Test` returned the matching Accounts (HTTP 200, results).
- `q=Test'` (a single quote) returned HTTP 200 with an empty list (`{"total":-2,"list":[]}`), no SQL error.
- `q=Test' AND '1'='1` and `q=Test' AND '1'='2` returned identical responses (both HTTP 200, empty).
A single quote causes no error, and a true versus a false condition return the same result, so the search term is treated as literal text and does not reach the SQL structure. **Likely false positive.**

## 4. Unified comparison matrix (report §6, step 10)

One row per unique candidate vulnerability, across all three methods.

| # | Vulnerability (type, location) | LLM (Phase 2) | SAST (Phase 3, custom) | DAST (Phase 4) | Final classification |
|---|---|---|---|---|---|
| L1 | OS command injection, `Pusher.php` | Potentially valid | Flagged — S1 (dangerous-exec) | Not reachable (WebSocket daemon off by default) | Candidate; code review / enable daemon |
| L2 | SQL injection, `BaseQueryComposer` | Requires further investigation | Not flagged (ORM + PDO::quote, by design) | Not confirmed (ZAP SQLi only on Stream) | Candidate; code review |
| L3 | SQL / ORM expression, `BaseQueryComposer` | Requires further investigation (A/B differ) | Not flagged (by design) | Not confirmed | Candidate; code review |
| L4 | SQL injection (full-text), `DefaultDataComposer` | Requires further investigation (A/B differ) | Not flagged (by design) | Tested (D6): safe | Likely safe; confirm in code review |
| L5 | SSTI, `Htmlizer` (LightnCandy) | Requires further investigation | Flagged — S2 (lightncandy) | Not reachable (template-author path) | Candidate; code review |
| L6 | HTML injection (email/PDF), `Htmlizer`/`Processor` | Requires further investigation | Flagged — S3 (email-html) | Not reachable (email/PDF output) | Candidate (HTML injection) |
| L7 | DOM-based XSS, template-manager `edit.tpl` | Requires further investigation | Flagged — S4 (triple-stash-targeted) | Not reachable (admin, URL fragment, CSP) | Candidate; code review |
| L8 | Stored XSS, WYSIWYG | Potentially valid | Flagged — S6 (triple-stash) + js | Tested (D3): standard KB path safe | Standard path safe; purification-disabled path → code review |
| L9 | Reflected XSS, Unsubscribe entry point | Likely false positive | Not flagged (str_replace, by design) | Tested (D5): invalid request → 404 | Likely FP; confirm in code review |
| L10 | HTML injection (email), `Processor` | Requires further investigation | Flagged — S3 (email-html) | Not reachable (email output) | Candidate (HTML injection) |
| L11 | Stored XSS, inbound email / wysiwyg | Likely false positive | Flagged — S7 (js-dom-xss, WARNING) | Not reachable (needs inbound mail server) | Candidate; code review |
| L12 | Stored XSS, stream post | Likely false positive | Flagged — S5 (triple-stash-targeted) | Tested (D4): displayed as encoded text | Not exploitable (safe) |
| — | SQL injection, Stream parameters | None (judged safe) | Not flagged (consistent) | ZAP 5 alerts (D1, D2): FP | False positive |

**How to read the matrix.** 
No candidate was confirmed as a real, exploitable vulnerability by any
method. DAST reached four candidates at runtime, all by manual tests (L4 search, L8 standard path, L9 reject path, L12), and all were
safe; its own SQL injection alerts on the Stream parameters were false positives (D1, D2). The tailored
SAST rules surfaced 8 of the 12 LLM candidates (L1, L5, L6, L7, L8, L10, L11, L12); SQL (L2–L4) and
reflected XSS (L9) were not covered by custom rules by design. The candidates no method could confirm
at runtime stay for code review in Phase 5.

## 5. Comparison notes (report §6, step 10)

### 5.1 Did the scanner reach the relevant functionality?
ZAP's automatic scan probed the API parameters found by the Spider and AJAX Spider and raised alerts only on the Stream parameters — all false positives; on its own it flagged no stored or reflected XSS. This is the risk the assignment names: a scanner can miss stored XSS if it does not submit content to a form and then visit the page that displays it. We therefore tested L8, L12 and L9 by hand (KB article, stream post, unsubscribe link) and inspected the resulting page. Tested at runtime by hand: L4 (search), L8 (standard path), L9 (reject path) and L12. L2, L3 and L7 sit on reachable endpoints, but ZAP raised nothing there (§2). L1, L5, L6, L10 and L11 are not exposed to a web scanner.

### 5.2 How the three methods compare
- **LLM (Phase 2):** widest reach — all 12 candidates — but many stayed "requires further investigation," and the two runs disagreed on L3 and L4. High recall, lower certainty.
- **SAST (Semgrep, custom, Phase 3):** after tailoring the rules to EspoCRM's own sources and sinks, it
  surfaced 8 of the 12 candidates (S1–S7) — 
  the OS-command, SSTI, email-HTML and XSS sinks. Precision is lower than the standard rulesets (499 raw matches → 7 in-scope after triage; most of the rest are audit-rule false positives). 
  SQL (L2–L4) and reflected XSS (L9) were not covered by design. Good overlap with the LLM, but every match is a candidate, not a confirmed vulnerability.
- **DAST (ZAP, Phase 4):** the only method that tests the running system with its real defenses active (DOMPurify, allow-list, hash check, CSP). It decided the reachable candidates at runtime, but is blind to what it cannot reach, and its own automatic alerts were all false positives.

The three methods are complementary: the LLM proposes candidates, SAST gives precise but narrow coverage, and DAST decides the reachable ones at runtime. No candidate was confirmed exploitable by any method.

## 6. Limitations

- **Black-box, no source.** ZAP tests the running application over HTTP; it sees responses, not code. It can show whether a probe changed a response, but not why an input is safe.
- **The automatic scanner reached few candidates.** The AJAX Spider crawled the SPA, but the active scan only exercised the parameters it discovered. It raised alerts on the Stream parameters only (all false positives) and found 0 XSS. The stored and reflected XSS candidates (L8, L9, L12) had to be tested by hand.
- **Paths not reachable from outside.** The WebSocket command path (L1), the server-side template compile (L5), the email / PDF output (L6, L10) and the inbound-email path (L11) are not exposed to a web scanner, so DAST could neither confirm nor rule them out.
- **Reached, but not the exact flagged path.** For L8 the standard WYSIWYG field was tested and found safe, but the purification-disabled template bodies — the path L8 actually flags — were not tested at runtime. For L9 only the invalid-hash path (404) was reached, not the valid-hash reflection path.
- **Authenticated as admin only.** All tests ran as the admin user. Lower-privilege or unauthenticated views may expose different inputs; this was not varied.
- **CSP not evaluated in isolation.** EspoCRM sends a Content Security Policy that may block several candidates (L7, L8) even if markup were injected. DAST did not measure the CSP's effect on its own.
- **A clean result is not proof of absence.** A safe result on a reachable path (L8 standard, L9 reject path, L12) shows that path is safe as tested; it does not prove the application is free of the candidates DAST could not reach. Those are decided by code review in Phase 5.
- **Strengths seen in this comparison.** DAST tested the real running system with its defenses active (DOMPurify, the orderBy allow-list, the unsubscribe hash check, the CSP), which SAST and the LLM could only reason about from the code. The three reachable XSS candidates were shown safe on the live system, and ZAP's SQL injection alerts were disproved with a controlled true/false test.