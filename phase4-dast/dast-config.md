# DAST configuration (report §6.1)

## Tool

| Item | Value |
|---|---|
| DAST tool | OWASP ZAP 2.17.0 (by Checkmarx) |
| License | Apache License 2.0 (open source, free to use) |
| Why ZAP | EspoCRM is a single-page application with a JSON REST API behind a login. ZAP's AJAX Spider runs a real browser to reach pages built by JavaScript; it supports authenticated scanning; and its manual request editor is needed to test the API parameters. Wapiti crawls HTML links and suits a SPA less; SQLmap is kept for targeted checks of a suspected SQL injection point. |
| ZAP proxy port | 8090 (8080 is used by the application) |
| Browser used | Chrome, launched from ZAP (Firefox was not installed) |

## Target application

| Item | Value |
|---|---|
| Application | EspoCRM, Docker image espocrm/espocrm:9.0.0-apache (matches Phase 2 / Phase 3 commit) |
| Database | mariadb:10.11 |
| Mail sink | MailHog (`mailhog/mailhog:v1.0.1`), defined in `compose.yaml`; web UI on 127.0.0.1:8025, SMTP 1025 on the compose network only. It is used for the Phase 5 L10 outgoing-email test and the Phase 7 after-fix check (SMTP setup: `phase5-verify/verify-config.md`). It was not part of the ZAP scan: the scan context is http://localhost:8080 only. |
| URL | http://localhost:8080 (bound to 127.0.0.1, local only) |
| Login | admin user defined in compose; password reset with `php command.php set-password admin` |
| Compose project | espocrm900 |
| Protocol | The app runs over HTTP on localhost:8080 (no TLS). The https://localhost:8080 node in the site tree was a stray browser entry with no alerts. The report and all alerts are on the HTTP site. |


## Test data (report §6.2 step 2)

| Data | For testing |
|---|---|
| 3 Accounts (Test Company 1–3) | search / where parameter (L2, L4) |
| 1 Knowledge Base article (Test Article, WYSIWYG body) | stored XSS in WYSIWYG field (L8) |
| 1 stream post on an Account | stored XSS in a stream post (L12) |
| Second regular user `tester` | viewing stored content as another user (needed to show stored XSS is not self-XSS) |


## Exploration (report §6.2 steps 3-5)

| Step | What was done |
|---|---|
| Context | "http://localhost:8080" defined as the scan context; external links (github, jquery, etc.) left out of context |
| Manual exploration | Logged in as admin through ZAP's browser; navigated Accounts, Knowledge Base, Users |
| Spider | Traditional spider: 208 URLs found, 57 nodes added |
| AJAX Spider | Chrome, 18 URLs crawled (reaches SPA pages built by JavaScript) |
| Coverage evidence | Spider reached /api/v1/Account, /api/v1/KnowledgeBaseArticle, /api/v1/User (see raw/ exports) |

## Passive scanning (report §6.2 step 6)

Passive scanning ran automatically during exploration. None of its alerts are injection or XSS; they are all configuration, information-disclosure, authentication or component alerts, which are out of scope for this assignment. The only in-scope alert in the whole scan — SQL Injection (5) — came from the active scan and is handled as D1 / D2. Evidence: `raw/zap-alerts-list-1.png`, `raw/zap-alerts-list-2.png`.

## Active scanning (report §6.2 step 7)

Active scan run against the in-context URLs found by the spiders, authenticated as admin.
Scan policy: default (injection and XSS active rules enabled). Result: 5 SQL Injection alert
instances, on stream-list parameters: `after`, `maxSize` (twice) and `offset` on `/api/v1/Stream`, and `orderBy` on `/api/v1/User/{id}/stream` (as listed in the ZAP report); 0 XSS
alerts. The SQL injection alerts were verified by hand as false positives (D1, D2 in `findings.csv`).
Evidence: `raw/zap-alerts-list-1.png`, `raw/zap-alerts-list-2.png`, `raw/after.png`,
`raw/sqli-orderby-rejected.png`.

## Raw output (report §6.2 step 3)

- `raw/2026-11-29-ZAP-Report-localhost.html` — exported ZAP report (alerts). HTML only; no JSON export.
- `raw/spider-urls.csv` — spider coverage (208 URLs).
- `raw/sites-tree*.png` — the crawled site tree.
- `raw/d1`–`d6` screenshots — manual verification evidence.
- Full ZAP session saved locally, not submitted due to size.