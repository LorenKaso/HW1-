# 2. Application Selection and Description {#s2}

## 2.1 Application Overview {#s2-1}

**EspoCRM** (<https://github.com/espocrm/espocrm>) is an open-source customer relationship management (CRM) web application. Organisations use it to manage accounts, contacts, leads, opportunities, cases, meetings and calls. It also has a team email client, a Knowledge Base and an activity *Stream*, where users post updates on records. Administrators can create custom entities and fields and edit email and PDF templates through the web UI.

Technically, EspoCRM is a PHP back end that exposes a JSON REST API under `/api/v1/`, plus a JavaScript single-page application (SPA) that builds the HTML in the browser. It meets every requirement in §2.1 of the assignment:

- **Open source:** the code is public on GitHub.
- **Real-world application:** it is a production CRM, not a deliberately vulnerable training app.
- **Web-based:** it has a web UI and a REST API.
- **Local deployment:** official Docker images are available.
- **Meaningful input processing and complexity:** it has a structured search language that is translated into SQL, user-written HTML and Markdown content, server-side template rendering, inbound email import, and an optional WebSocket daemon that runs shell commands.

The instructor approved the selection proposal (`phase0-proposal/EspoCRM_Application_Selection_Proposal.pdf`) before the investigation started.

## 2.2 Technology Stack {#s2-2}

| Component | Technology / Version |
|---|---|
| Programming language | **PHP 8.3.16** on the server (from the `espocrm/espocrm:9.0.0-apache` image; `composer.json` requires PHP ≥ 8.2 and < 8.5). **JavaScript** (ES modules) on the client. |
| Framework | **Slim 4.14** for API routing, plus the EspoCRM core: a DI container, controllers that call record services, and EspoCRM's own ORM (`application/Espo/ORM`). |
| Database | **MariaDB 10.11** (MySQL dialect), accessed only through the EspoCRM ORM. The ORM builds the SQL text in `BaseQueryComposer` and escapes values with `PDO::quote()`; it does not bind them as prepared-statement parameters. Doctrine DBAL 3.9 is used for schema management only. |
| Web server | **Apache 2.4.62** (Debian), from the official image `espocrm/espocrm:9.0.0-apache`. |
| Frontend framework | Backbone 1.x SPA with **Handlebars 4.7** templates, jQuery 3.7, marked 4.0 (Markdown), **DOMPurify 2.5.6** (HTML sanitizer) and Summernote 0.8.20 (WYSIWYG editor). |
| Other relevant components | **LightnCandy**, EspoCRM fork `dev-espo` (server-side Handlebars for email and PDF templates, called through `Core/Htmlizer/Htmlizer.php`). Michelf Markdown (notification emails). laminas-mail (IMAP/SMTP). **Ratchet 0.4 WebSocket daemon** with the ZeroMQ extension (optional, off by default). Symfony Process (used by the L1 fix). |

## 2.3 Installation and Configuration {#s2-3}

**Version pinning.** The selection proposal quotes `4e7f1692af2c…`. That is the *annotated tag object* of tag `9.0.0`, which points to commit **`edc39c229c67cfe2198bed98a229a3719aeb01b2`** (2025-01-19). Both identify the same code. Every `file:line` in this report refers to commit `edc39c2`. The EspoCRM source is included in the repository as the git submodule `espocrm/`, unmodified. The Phase 7 patch was applied only for the after-fix tests.

**Deployment.** Docker Compose on the local machine, with the official image and every port bound to `127.0.0.1`. The compose file is `phase4-dast/compose.yaml`:

@@pre phase4-dast/compose.yaml

Commands to reproduce the deployment (from the repository root):

```bash
git submodule update --init espocrm                     # EspoCRM source at edc39c2 (code reading, SAST)
git -C espocrm rev-parse HEAD                           # must print edc39c229c67cfe2198bed98a229a3719aeb01b2
docker compose -f phase4-dast/compose.yaml -p hw1 up -d # MariaDB + EspoCRM + MailHog
docker compose -f phase4-dast/compose.yaml -p hw1 exec espocrm php -v   # PHP 8.3.16
# EspoCRM:     http://localhost:8080   (admin / Admin1234, set in compose.yaml)
# MailHog UI:  http://localhost:8025   (lab outbound-mail sink, used for L10)
```

**Configuration changes and local modifications** (recorded as required by §2.4 of the assignment):

| Change | Where | Why |
|---|---|---|
| MailHog container added (`mailhog/mailhog:v1.0.1`). Its SMTP port 1025 is reachable only on the compose network. | `phase4-dast/compose.yaml` (commit `ca6d654`) | Outbound-mail sink, used to capture the emails in the L10 test (Phase 5) and the L10 after-fix check (Phase 7). |
| Outbound SMTP set to `mailhog:1025`, with no authentication and no TLS; From address `noreply@lab.test`. | Administration → Settings → Outbound Emails (runtime setting, reverted after the test) | Only so that the L10 email could be delivered. This is runtime state, so it is not part of `compose.yaml`. |
| WebSocket left **disabled** (the default, `useWebSocket = false`). | – | L1 was proven with a harness that runs the exact vulnerable code in the same image (§7, L1). The full daemon path was not driven. |
| GreenMail (inbound IMAP/SMTP), planned in Phase 1, was **not used**. | – | No inbound mail server was run. L11 was tested with an equivalent API-created email (§7, L11). |
| No change to the EspoCRM source, except the Phase 7 patch for the after-fix tests. | `phase7-remediation/espocrm-remediation.patch` | – |

**Instances.** Phase 4 (DAST) ran on the compose project `espocrm900`. Phase 5 and Phase 7 ran on a fresh project `hw1`. Both used the same image and the same source commit. The databases started empty. The test data was seeded through the UI or the API: 3 Accounts, a Knowledge Base article, stream posts, a second regular user, email templates, an archived email and a contact. The full list is in `phase4-dast/dast-config.md` and `phase5-verify/verify-config.md`.

**Tooling environment.** Windows 11, Docker Desktop (Engine 29.9.3) and Git Bash. Semgrep ran in its Docker image, pinned by digest. ZAP 2.17.0 ran as the desktop application with Chrome. The browser verification in Phase 5 used headless Microsoft Edge driven by Playwright.

## 2.4 Selected Components {#s2-4}

The five components from the approved proposal, why each is relevant to injection or XSS, and the Phase 1 flows (§3.3) that came from each:

| # | Component | Why it is relevant to injection / XSS | Phase 1 flows → findings |
|---|---|---|---|
| 1 | **Search and filtering in the API** (`GET /api/v1/{Entity}`, global search) | The client sends a structured query language (`where[]`, `orderBy`, `textFilter`, `q`, `select`). It controls the query's *structure*, not only its values, and the ORM turns it into SQL text. | F1, F2, F3 → L2, L3, L4, D1 (SQL injection) |
| 2 | **Stream** (posts, comments) | Stream filters become SQL. Post text is stored, rendered as Markdown and HTML, and shown to every follower of the record. | F4 → L12 (stored XSS); stream parameters → D1 |
| 3 | **Knowledge Base articles** | The article body is user-written WYSIWYG HTML, stored and shown to other users and portals. | F5 → L8 (stored XSS, sanitizer) |
| 4 | **Emails and email templates** | Inbound email from outside senders needs no account. Email templates are compiled on the server by LightnCandy, and record values are inserted into outgoing HTML email. | F6, F7 → L5 (SSTI), L6, L10 (HTML injection), L11 (stored XSS) |
| 5 | **Admin settings and custom fields** | Labels and names written by admins are shown on many pages. The admin Template Manager builds its title from the URL. | F8 → L7 (DOM XSS / HTML injection). Labels: admin-only candidates (§3.3) |

Phase 1 added three **cross-cutting surfaces** that the components share: the SPA router (`location.hash`, the DOM-XSS source for F8), the optional **WebSocket daemon** (F9 → L1, OS command injection), and the public **entry points** such as unsubscribe (F10 → L9, reflected XSS). Two inputs from the proposal were dropped after reconnaissance because they had no investigable flow. The *application name* reaches the page only through jQuery `.text()`, a text sink. *Attachment names* are rendered like any escaped varchar.
