# Phase 4 — Manual testing (report §6.3)

Automated DAST does not test every input or path, so the functionality below was tested by hand
with controlled inputs, logged in as admin. Full per-test detail is in `comparison.md` §3 and
`findings.csv` (D1–D6); screenshots in `raw/`.

| §6.3 category | What was tested | Controlled input | Evidence | Interpreted as SQL/cmd/template/script? |
|---|---|---|---|---|
| Search fields | Accounts global search `q` (D6) | `q=Test'`; `q=Test' AND '1'='1` vs `'1'='2` | identical HTTP 200 / empty, no SQL error | No — literal search text |
| Form submissions | KB article save (D3); stream post (D4) | `<img src=x onerror=alert('x')>` | stored, then rendered sanitized (`raw/d3-kb-img-sanitized.png`) | No — handler stripped / encoded |
| User-generated content | KB body (D3); stream post (D4) | same payload | DOM shows `<img src="x">` / text | No — sanitized by DOMPurify / encoded |
| API parameters | Stream `after` (D1), `orderBy` (D2) | `after=...AND 1=1--` vs `1=2--`; `orderBy=number;SELECT 1--` | identical responses; HTTP 400 allow-list (`raw/after.png`, `raw/sqli-orderby-rejected.png`) | No — false positives; never reaches SQL |
| Data displayed in HTML pages | KB render (D3), stream (D4), unsubscribe (D5) | img payload / invalid `hash` | DOM sanitized; HTTP 404 (`raw/d5-unsubscribe-404.png`) | No — not reflected into HTML/script |
| DB-query functionality | Stream + search SQL paths (D1, D2, D6) | boolean true vs false, single quote | true and false conditions return identical results | No — input does not change SQL logic |

**Why every answer is "No".** On each reachable path a real defense held: values are escaped with
`PDO::quote()` (SQL), `orderBy` is limited to an allow-list, stored HTML is sanitized by DOMPurify or
encoded (XSS), and the unsubscribe entry point verifies a hash before rendering (reflected). The
controlled inputs therefore stayed as data, not code.

**What "No" means here.** "No" = the input was not interpreted as code on the path tested, with the
input tested — i.e. not exploitable as tested. It is not proof the whole application is free of these
issues. The paths an external scanner cannot reach — OS command (L1), SSTI (L5), email/PDF HTML
(L6, L10) and inbound-email XSS (L11) — were not exercised here and are decided in Phase 5. L10 was tested
there at runtime: a real email was sent through the lab's MailHog mail sink (defined in `compose.yaml`) and
captured. L11 was tested with an API probe, because there is no inbound mail server. L1 was tested with a
runtime PoC, L5 by code reading plus a template-prepare probe, and L6 by code reading.