# 6. DAST-Based Vulnerability Discovery {#s6}

<div class="box key"><p><span class="tag t-tool">TOOL OUTPUT</span> This section reports the scanner alerts, the manual tests and our initial assessment of each. The verdicts are in §7. All Phase 4 material is in <code>phase4-dast/</code>.</p></div>

## 6.1 Tool and Configuration {#s6-1}

| Item | Value |
|---|---|
| DAST tool | **OWASP ZAP 2.17.0** (Apache License 2.0), desktop application |
| Why this tool | EspoCRM is a single-page application with a JSON API behind a login. ZAP's **AJAX Spider** drives a real browser to reach pages that are built by JavaScript. ZAP supports authenticated scanning, and its Manual Request Editor can test API parameters directly. Wapiti crawls HTML links, which suits a SPA poorly. SQLmap was kept in reserve for a confirmed SQL injection point, and none was found. |
| Supporting manual testing | ZAP Manual Request Editor, plus a browser (Chrome launched from ZAP) |
| Proxy | ZAP on port 8090 (the application uses 8080). Chrome was launched from ZAP. |
| Target | `http://localhost:8080` (bound to 127.0.0.1), image `espocrm/espocrm:9.0.0-apache`, `mariadb:10.11`, compose project `espocrm900`. HTTP only; the stray `https://localhost:8080` node in the site tree had no alerts. |
| Authentication | Logged in as the `admin` user through ZAP's browser, so the spiders and the active scan ran inside the admin session |
| Scan context | `http://localhost:8080` only. External links (GitHub, jQuery CDN, etc.) were excluded. The MailHog UI was not in scope. |
| Passive scan | On during the whole exploration (ZAP default) |
| Active scan | The **default policy**, which includes the injection and XSS active rules, run against every in-context URL found by the spiders |
| Dates | Scans and manual tests on 2026-11-28; report exported on 2026-11-29 |
| Raw output | `raw/2026-11-29-ZAP-Report-localhost.html` (the full ZAP report), `raw/spider-urls.csv`, site-tree and alert-list screenshots, and the `d1`–`d6` manual-test screenshots |

## 6.2 Application Exploration {#s6-2}

| Step (§6.2 of the assignment) | What was done |
|---|---|
| 2. Test data | 3 Accounts ("Test Company 1–3") for the search and `where` parameters; 1 Knowledge Base article with a WYSIWYG body; 1 stream post on an Account; a second regular user `tester`, to view stored content as another user. |
| 3–4. Manual exploration | Logged in as admin through ZAP's browser and navigated Accounts, Knowledge Base and Users, so ZAP recorded the API calls these views make. |
| 4. Traditional Spider | **208 URLs** found (165 in scope, 43 external) and 57 nodes added. All were GET requests. |
| 4. AJAX Spider (Chrome) | **18 URLs** crawled from the SPA |
| 5. Coverage check | The spiders reached `/api/v1/Account`, `/api/v1/KnowledgeBaseArticle` and `/api/v1/User`, plus the stream lists `/api/v1/Stream` and `/api/v1/User/{id}/stream` with their list parameters (`maxSize`, `offset`, `orderBy`, `order`, `after`) (Figures 6.1 and 6.2, Appendix D.3). |
| Not reached by the scanner | The unsubscribe entry point, email templates, PDF output, the WebSocket channel, any full-text `q` / `textFilter` parameter, and any submit-then-view flow for stored content. This is why the manual tests in §6.4 were needed. |

@@img phase4-dast/raw/sites-tree-api.png | **Figure 6.1** – ZAP site tree: the `/api/v1/` endpoints that the spiders reached (authenticated). | 42%

@@img phase4-dast/raw/sites-tree-client.png | **Figure 6.2** – ZAP site tree: the client resources and SPA pages that were reached. | 42%

## 6.3 Results {#s6-3}

ZAP raised **25 alert types**. Only one, **SQL Injection** (High, 5 instances), is an injection or XSS alert. It came from the active scan. ZAP raised **no XSS alert** of any kind. The full alert summary, with our relevance note for each alert:

@@zap-summary

**The 5 SQL injection instances**, as listed in the ZAP report (Appendix D.1):

@@zap-sqli

**Passive scan.** None of the passive alerts are injection or XSS. They are about configuration, information disclosure, authentication or components, which are out of scope (§1.1). Two of them still matter to this study:

- **Vulnerable JS Library** (High): the bundled DOMPurify 2.5.6 has published advisories. Phase 5 relies on DOMPurify for L11 and L12, so this stays an open question for both (§7, §8.2 Q10).
- **CSP Header Not Set**: ZAP lists only JSON API responses and `sitemap.xml`. The HTML pages that L7, L8 and L11 depend on *do* send a CSP (`phase5-verify/raw/security-headers.txt`).

@@img phase4-dast/raw/zap-alerts-list-1.png | **Figure 6.3** – The ZAP alert list (part 1), including the SQL Injection alert group on the Stream parameters. | 75%

## 6.4 Manual Testing {#s6-4}

The automated scan does not submit content and then view it, and it does not reach every input. So we tested the relevant functionality by hand, logged in as admin, with controlled inputs. Each test asks one question: *is the input interpreted as SQL, a command, a template or script?*

| §6.3 category | What was tested | Controlled input | Evidence | Interpreted as code? |
|---|---|---|---|---|
| Search fields | Accounts global search `q` (D6) | `q=Test'`; `q=Test' AND '1'='1` vs `'1'='2` | identical HTTP 200 empty responses, no SQL error | No: treated as literal search text |
| Form submissions | KB article save (D3); stream post (D4) | `<img src=x onerror=alert('x')>` | stored, then rendered sanitized (Figure 6.6) | No: the handler was stripped or the markup encoded |
| User-generated content | KB body (D3); stream post (D4) | the same payload | the DOM shows `<img src="x">`, or the markup as text | No: sanitized by DOMPurify or encoded |
| API parameters | Stream `after` (D1), `orderBy` (D2) | `after=… AND 1=1--` vs `1=2--`; `orderBy=number;SELECT 1--` | identical responses; HTTP 400 from the allow-list (Figures 6.4, 6.5) | No: false positives; the input never changes the SQL |
| Data displayed in HTML pages | KB (D3), stream (D4), unsubscribe (D5) | the img payload; an invalid `hash` | DOM sanitized; HTTP 404 (Figure 6.7) | No: not reflected into HTML or script |
| Functions that build DB queries | Stream and search SQL paths (D1, D2, D6) | true vs false condition, single quote | true and false give identical results | No: the input does not change the SQL logic |

**D1: SQL injection, Stream `after` (ZAP alert) → likely false positive.** We sent `after=2026-11-28 11:37:24 AND 1=1--` and the same with `AND 1=2--`. Both returned HTTP 200 with Content-Length 87 and the same body, `{"total":-2,"list":[],…}`. Only the `reactionsCheckDate` timestamp differed, and it comes from the server clock, not from the input. That timestamp is the difference ZAP measured.

**D2: SQL injection, `orderBy` → likely false positive.** `orderBy=number;SELECT 1--` returned **HTTP 400** with `X-Status-Reason: Order by non-existing field`. The value is checked against the entity's existing attributes (an allow-list) before any SQL is built. ZAP's `orderBy` instance was on `/api/v1/User/{id}/stream`; the hand test used `/api/v1/Stream`, which goes through the same `Order\Applier`.

**D3: stored XSS, KB WYSIWYG body (tests L8) → likely false positive.** We entered `<img src=x onerror=alert('XSS-KB')>` in the editor's code view and saved it. The article rendered `<img src="x">`, with the handler removed by DOMPurify. *Limitation:* this is the standard field. The template-body fields that L8 is actually about (purification disabled) were not tested here; Phase 5 tested them.

**D4: stored XSS, stream post (tests L12) → likely false positive.** We posted `<img src=x onerror=alert('XSS-test')>` to an Account stream. It was displayed as encoded text, and no code ran.

**D5: reflected XSS, unsubscribe (tests L9) → likely false positive.** A payload in `id` with an invalid `hash` returned **HTTP 404**, and the payload was never written to the page. *Limitation:* the valid-hash reflection path was not reached here; Phase 5 reached it.

**D6: SQL injection, Accounts search `q` (tests L4 / L2) → likely false positive.** The baseline `q=Test` returned the Accounts (HTTP 200, 2856 bytes). `q=Test'` returned HTTP 200 with an empty list and no SQL error. The true and false conditions returned identical responses. *Limitation:* both sides were empty, so the comparison is weak. Phase 5 replaced it with the actual SQL captured in the database log.

@@img phase4-dast/raw/d1-after-identical-87.png | **Figure 6.4** – D1: the true and false `after` conditions return identical 87-byte responses. | 80%

@@img phase4-dast/raw/d2-orderby-400.png | **Figure 6.5** – D2: `orderBy=number;SELECT 1--` is rejected with HTTP 400, "Order by non-existing field". | 80%

@@img phase4-dast/raw/d3-kb-img-sanitized.png | **Figure 6.6** – D3: the KB article body is rendered as `<img src="x">`, with the `onerror` handler stripped. | 80%

@@img phase4-dast/raw/d5-unsubscribe-404.png | **Figure 6.7** – D5: unsubscribe with an invalid hash returns 404, and the payload is never rendered. | 80%

## 6.5 Findings Table {#s6-5}

From `phase4-dast/dast-results-table.csv`. The *initial assessment* is our Phase 4 view; the verdicts are in §7.

@@csv phase4-dast/dast-results-table.csv | finding_id:ID | vulnerability_type:Vulnerability type | tool:Tool | url_endpoint:URL / endpoint | parameter:Parameter | test_input:Test input | observed_response:Observed result | initial_assessment:Initial assessment

## 6.6 Comparison with the LLM and SAST findings {#s6-6}

ZAP's automatic scan reported **none** of the 12 LLM candidates. The table shows, for each candidate, whether DAST could reach it at runtime.

| LLM finding | Reachable at runtime? | DAST result |
|---|---|---|
| L1 OS command | No: the WebSocket daemon is off by default, and the sink is reached through a WAMP subscribe message, not HTTP | Not tested |
| L2 SQLi `where[]` | Partly: the parameters are live, but ZAP raised nothing there | Not confirmed |
| L3 SQL/ORM expression | No: depends on an expression-type custom `where` in the metadata | Not confirmed |
| L4 SQLi full-text | Partly: `q` is live | D6: safe |
| L5 SSTI | No: needs a template author; the compilation happens on the server | Not tested |
| L6, L10 HTML injection | No: the output goes to an email client or a PDF | Not tested |
| L7 DOM XSS / HTML injection | Partly: an admin `#hash` route, and ZAP does not fuzz fragments | Not confirmed |
| L8 stored XSS | Standard path only (the KB field) | D3: standard path safe |
| L9 reflected XSS | Invalid-hash path only | D5: rejected (404) |
| L11 stored XSS (inbound email) | No: needs inbound mail | Not tested |
| L12 stored XSS (stream) | Yes | D4: rendered as encoded text |
| SAST S1–S7 | The same sinks as the matching L findings | – |

In short, DAST reached 4 of the 12 LLM candidates (L4, L8, L9, L12), all through manual tests, and all were safe on the path it could reach. Its own automatic alerts (D1, D2) were false positives. It could not reach the WebSocket, template, email and PDF channels at all. §8.2 (Q10) shows that the three confirmed vulnerabilities are on exactly these channels.
