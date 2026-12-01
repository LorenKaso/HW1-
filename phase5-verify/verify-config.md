# Phase 5 – Verification environment and configuration

**Dates:** probes 2026-11-28 to 2026-12-01 (L2, L4, L8, L9, L12 on 2026-11-30; L1, L5, L7, L10, L11 on 2026-12-01). The Phase 7 after-fix checks (`*-fix-after.*`) were also run on 2026-12-01.

**Target:** EspoCRM 9.0.0, tag `9.0.0` = commit `edc39c229c67cfe2198bed98a229a3719aeb01b2`, the same code analysed in Phases 2–4.

**Deployment:** `docker compose -f phase4-dast/compose.yaml -p hw1 up -d`
- `espocrm/espocrm:9.0.0-apache` (PHP 8.3.16, Apache) on http://localhost:8080
- `mariadb:10.11`
- Docker Engine 29.9.3.
- **Mail capture (L10):** the MailHog service is now defined in `phase4-dast/compose.yaml`
  (commit `ca6d654`) and comes up with the stack; it acts as the lab's outbound mail sink, so the
  emails sent in the L10 test (and the Phase 7 L10 after-fix check) could be captured and inspected
  (`raw/L6-L10-email-capture.*`, `raw/L10-fix-after.*`). Pointing EspoCRM's outbound SMTP at MailHog
  is a runtime step, not a `compose.yaml` setting — see **Mail sink setup for L10** below. The
  GreenMail container planned in Phase 1 was not used, and no inbound email was delivered (L11 used
  an equivalent API probe).
- **L1 runtime PoC:** run in a throwaway container of the same image
  (`docker run --rm --entrypoint php … espocrm/espocrm:9.0.0-apache`), not against the live instance.
- Authenticated as the admin user `admin` / `Admin1234` (HTTP Basic) for the API probes.
- Fresh instance: the database started empty, so each test seeds its own data through live API/browser probes. This is a different physical instance from the Phase 4 run; the image digest and source commit are identical.

**Mail sink setup for L10 (reproduction):** the MailHog service (`mailhog/mailhog:v1.0.1`) ships in
`phase4-dast/compose.yaml`; its web UI is at http://localhost:8025 and its SMTP port `1025` is on the
compose network only (not published to the host). To make EspoCRM deliver into it, its outbound SMTP
was set at test time via **Administration → Settings → Outbound Emails** (equivalently the
`data/config.php` SMTP keys):
- SMTP server: `mailhog`
- SMTP port: `1025`
- Auth: **none** (no username/password)
- Security: **none** (no SSL/TLS — MailHog listens plaintext on 1025)
- From address: `noreply@lab.test` (display name "EspoCRM Lab"), as recorded in the captured mail
  (`raw/L6-L10-email-capture.txt`, `raw/L10-fix-after.txt`).

This SMTP configuration was applied only for the L10 send test and the Phase 7 L10 after-fix check,
then reverted; it is runtime state, so it is not part of `compose.yaml`.

**Source reading:** the pinned source is read with `git show edc39c2:<path>` from the unmodified checkout at `espocrm/`, so line numbers match Phases 2–4.

**Test data created during verification** (seeded idempotently by the live probes):
- `Account` "TestInjectionAccount" — baseline for the SQLi tests (L2).
- `Email` "TestFtMatch …" — gives the full-text (MATCH) path real data (L4).
- `EmailTemplate` "XSS-Probe-Tpl" + 10 `L8-vec-*` templates — L8 payloads.
- `Note` (stream Post) on `Account` "Test Company 2" (id `6b0a296f97a2adb5d`) — L12 payload.
- `Contact` with `l9-victim-1796043771@example.com` (id `6b0d73fe2394b951a`), created during L9 test 2b (not pre-seeded) — L9 valid-hash path.
- `User` "reguser" (type=regular, no roles) — L8 severity / ACL check.
- `EmailTemplate` probes applied to `Account` "Test Company 2" through `…/prepare` — L5 (Htmlizer probes) and L10 (`{Account.description}` placeholder).
- `Account.description` set to the L10 HTML payload — L10 delivered-email test.
- `Email` (status Archived, `isHtml`) with the L11 payload body — L11 iframe render.

**Scope (per §7.1):** full §7.1 verification of every finding reported by **two of the three** approaches: **{L1, L4, L5, L6, L7, L8, L9, L10, L11, L12}**. SAST ∩ LLM contributes L1, L5, L6, L7, L8, L10, L11, L12 (custom Semgrep rules S1–S7). LLM ∩ DAST adds L4 and L9 (Phase 4 D6/D5). L8 and L12 are reported by all three. Single-approach findings get a short block: **L3** (LLM) and **D1**, the Stream SQLi (DAST/ZAP). **L2** is LLM-only (DAST tested only the adjacent `q` surface, not `where[]`) but is verified in full anyway. The standard `semgrep --config=auto` run (SSRF/path matches, e.g. `extension.php`) is out of scope, because Phase 3 counts custom rules only.

**How each client-side / server-side control was verified (no reliance on a code port):**
- **Live app in a real browser:** headless Microsoft Edge driven by Playwright runs the *actual* client code (`moderateSanitizeHtml`, the Summernote editor, the iframe render) and records JS dialogs + CSP violations. For L8, each payload vector ran in its own fresh browser process, in both modes — with the page CSP enforced as shipped, and (as a control) with the browser ignoring the CSP (`bypass_csp`, which simulates `clientCspDisabled` without changing app config). L7 (template-manager) and L12 (stream post) were driven the same way.
- **PHP in the container:** the L9 hash is minted with `php -r` using the same expression as `Hasher::hash` (secret never printed; `raw/L9-unsubscribe.txt`).
- **Actual SQL at the sink:** MariaDB `general_log` captured the real full-text query for each L4 payload (`raw/L4-fulltext-sqli.txt`).
- **Live CSP header:** `raw/security-headers.txt`.

**Test data creation + full request/response logs** come from the live API/browser probes in this phase (idempotent seeding). `findings.csv` is maintained by hand (proper CSV quoting; 11 columns including a `merged_source_ids` column so every Phase 2–4 ID appears once; one row per unique finding, 13 rows).

**Evidence files (`raw/`), all in the repository:**
- L1: `L1-cmdi-poc.txt`, `L1-cmdi-poc.php` (harness, retained so the run is reproducible).
- L2: `L2-where-sqli.txt`, `L2-callsites-audit.txt`. L4: `L4-fulltext-sqli.txt`.
- L5: `L5-lightncandy-flags.txt`, `L5-ssti-prepare.txt`.
- L6/L10: `L6-L10-michelf-defaults.txt`, `L6-L10-prepare-body.txt`, `L6-L10-email-capture.txt`, `L6-L10-email-capture.png`.
- L7: `L7-template-manager.json`, `L7-template-manager.png`, `L7-backbone-decode.txt`, `L7-csp-header.txt`.
- L8: `L8-emailtemplate-store.txt`, `L8-nonadmin-acl.txt`, `L8-bypass-vectors.json`, `L8-control-benign.json`, `L8-violation-location.json`, `L8-browser-enforced.png`, `L8-browser-bypassed.png`, `security-headers.txt`.
- L9: `L9-unsubscribe.txt`, `L9-json-encode.txt`. L11: `L11-email-render.json`, `L11-email-render.png`.
- L12: `L12-stream-post.txt`, `L12-stream-render.json`, `L12-stream-render.png`.
- Phase 7 after-fix checks (kept here next to the "before" evidence): `L1-fix-after.php` (harness), `L1-fix-after.txt`, `L7-fix-after.txt`, `L7-fix-after.png`, `L10-fix-after.txt`, `L10-fix-after.png`.

Apart from the two L1 harnesses (`L1-cmdi-poc.php`, `L1-fix-after.php`), the verification scripts ran from a throwaway scratch workspace and are not retained, so those runs cannot be repeated from the repository alone; their captured output is the evidence above.
