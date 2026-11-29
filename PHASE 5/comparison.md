# Phase 5 – Independent Verification and Technical Analysis

**Target:** EspoCRM 9.0.0 (commit `edc39c2`), local Docker instance, authenticated as admin. See `verify-config.md` for the environment, versions, and test data. Evidence: `raw/`, test harnesses in `scripts/`.

## 1. What Phase 5 verifies, and why this set

Assignment §7.1 requires full independent verification of **every finding reported by at least two of the three approaches** (LLM, SAST, DAST). Working through the three phase CSVs:

- **SAST (Semgrep, custom rules — Phase 3)** reported S1–S7, mapping to **L1 (S1), L5 (S2), L6/L10 (S3), L7 (S4), L12 (S5), L8 (S6), L11 (S7)** → overlaps the LLM on L1, L5, L6, L7, L8, L10, L11, L12.
- **DAST (ZAP) automatic** reported only the Stream SQLi (D1/D2, both FP, LLM judged that surface safe) → DAST-only.
- **DAST manual** tests **D3/D4/D5/D6** were deliberate tests of LLM candidates, logged as DAST findings — the genuine **LLM + DAST** overlaps.

So the two-of-three set is **{L4, L8, L9, L12}**. **L2** is LLM-only with an *adjacent* DAST test (D6 tested the `q`/`textFilter` SQLi surface, not the `where[]` path), so strictly it is not two-of-three; it is verified here **in full anyway**, beyond the §7.1 requirement, because it shares the SQLi surface. The remaining findings are single-phase and get a short verification block (§3) carrying their prior classification: **L1, L3, L5–L7, L10, L11** (LLM only), **S1** (SAST only), **Stream SQLi** (DAST only).

> Per the rubric, a well-reasoned *False positive* / *Unconfirmed* earns the same credit as *Confirmed*, and a finding is **not** called a false positive merely because it could not be reproduced — every classification below rests on a positively-identified control, verified at runtime or in the real code.

**Duplicate consolidation (§7.1 "Duplicate").** The DAST findings are tests of LLM hypotheses and are merged, not counted separately: **D3 = DAST test of the L8 hypothesis on the standard WYSIWYG path → merged into L8**; **D4 → merged into L12**; **D5 → merged into L9**; **D6 → merged into L4** (and the adjacent L2 surface). **D1 and D2** are one underlying issue (Stream-params SQLi), counted once as **D1**. The `merged_source_ids` column in `findings.csv` lists the original Phase 2–4 IDs so each appears exactly once.

## 2. Per-finding verification (§7.1)

---

### L2 — SQL injection via `where[]` complex expression / `#` alias → **False positive**

*Reported by:* LLM (A+B) as F2/SQLI-1; DAST tested the adjacent `q` surface (D6). *Verification procedure:* locate the sink and the ban, audit all where call sites, then send complex-expression `where[]` payloads to the live list API.

- **A. Code.** `BaseQueryComposer.php:1300-1331` emits a complex-expression argument into the WHERE clause; the gate is `Core/Select/Where/Checker.php:110-118`:
  ```php
  if ($attribute && $forbidComplexExpressions) {
      if (QueryUtil::isComplexExpression($attribute)) {
          throw new Forbidden("Complex expressions are forbidden in where.");
      }
  }
  ```
  `isComplexExpression` (`QueryComposer/Util.php:34-57`) returns true if the attribute starts with `#`, contains `.` or `:`, or is a quoted/numeric literal.
- **B. Source.** `where[]` items on `GET /api/v1/{Entity}` — `where[i][attribute]`, controllable by **any authenticated user** (admin here).
- **C. Data flow.** list action → `SearchParams` → `SelectBuilder`. The list service (`Core/Record/Service.php:836`) builds with `withStrictAccessControl()` (`SelectBuilder.php:217`) → `withComplexExpressionsForbidden()` → the flag reaches the Checker via `applyWhereItem` (`:428`).
- **D. Controls.** The complex-expression ban above. I audited **all 17** `withSearchParams`/`withWhere` builder call sites (`raw/L2-callsites-audit.txt`): every externally reachable list path applies `withStrictAccessControl` or `withComplexExpressionsForbidden`. The only site without it nearby — `Tools/Notification/RecordService.php:72` — takes **no** user `where`; its controller builds a fixed server-side `where` on `createdAt`/`userId`.
- **E/F. Controlled test** (`raw/L2-where-sqli.txt`, full request/response): on `GET /api/v1/Account`, `attribute=name` → **200** (baseline); `#name`, `MONTH:(createdAt)`, `assignedUser.id`, `#(SELECT 1)` → **403 "Complex expressions are forbidden in where"**; `name)--` → **400 "Not existing attribute"**. Every complex-expression branch is rejected before SQL is built.
- **G. Classification: False positive.** The `#`/complex-expression branch is unreachable through the list API; the strict-access-control path forbids it at `Checker.php:117`.
- **Impact if reachable:** SQL injection in WHERE (high). **Remediation:** none required; keep the ban on every user-`where` entry point.

---

### L4 — SQL injection via full-text `textFilter` / `q` → **False positive**

*Reported by:* LLM (A+B) as F4/SQLI-2; DAST (D6). *Verification procedure:* capture the real SQL at the sink (MariaDB `general_log`) for LIKE and MATCH payloads, and round-trip the filter through the real PHP serializer/parser.

- **A. Code.** `FullTextSearch/DefaultDataComposer.php:86-111` builds `MATCH_*` via `Expression\Util::composeFunction`; `BaseQueryComposer.php:905-916` emits `MATCH (...) AGAINST (...)`; the terminal quoter is `BaseQueryComposer::quote()` → `PDO::quote()` (`:2294`).
- **B. Source.** `textFilter` / `q` on list and global search.
- **C. Data flow.** search text → serialized as a single-quoted, `'`-escaped argument → the expression string is **re-parsed** → the filter is the **last** MATCH argument → unescaped → `PDO::quote()`.
- **D/E/F. Controls — verified three ways:**
  1. **Actual SQL at the sink** (MariaDB `general_log`, `raw/L4-L2-actual-sql.txt`). `Account` search compiles to LIKE, `Email` (full-text) to MATCH; in both the user quote is backslash-escaped by PDO:
     ```sql
     ... WHERE (account.name LIKE 'TestInjection\' AND \'1\'=\'1%') AND account.deleted = 0
     ... WHERE (MATCH (email.name, email.body_plain, email.body)
                AGAINST ('TestFtMatch\' OR 1=1 ' IN BOOLEAN MODE) <> 0) ...
     ```
     The whole `' AND '1'='1` / `' OR 1=1` sits **inside** the quoted literal — it is data, not syntax.
  2. **Round-trip through the REAL PHP classes** (`l4_l9_php_real.php`, `raw/L4-L9-php-real.txt`): `Expression\Util::composeFunction` + `QueryComposer\Util::parseArgumentListFromFunctionContent` yield exactly **3** arguments for every payload (`Test' OR 1=1-- -`, `a','b`, `x')) UNION SELECT ((`, `Test\' UNION`).
  3. **Live black-box** (`raw/L4-fulltext-sqli.txt`): baseline matches; a single quote returns 0 with no SQL error.
- **G. Classification: False positive.** The search text is a quoted literal at the sink on both the LIKE and MATCH paths; it cannot alter SQL structure.
- **Impact if real:** full-text SQL injection (high). **Remediation:** none required.

> *Note on the earlier true/false test:* in Phase 4 (D6) both the true and false conditions returned empty, which is weak on its own (both sides were already empty). The `general_log` SQL above is the decisive evidence and supersedes it — it shows the payload escaped and quoted at the sink, and confirms the MATCH path (not only LIKE) was exercised.

---

### L8 — Stored XSS via the weak sanitizer on purification-disabled template bodies → **False positive (not exploitable as shipped; sanitizer bypassable, CSP blocks execution)**

*Reported by:* LLM (A+B) as F7/XSS-1; DAST tested the standard WYSIWYG path (D3). *Verification procedure:* confirm the flag + store a payload via API, then run 10 bypass vectors in the real editor/detail views with the CSP enforced and (as a control) bypassed.

Phase 4 (D3) only tested the standard KB field (DOMPurify). The flagged path is the **email-template / PDF-template / template-manager body** fields, which set `htmlPurificationForEditDisabled = true` (confirmed in `client/src/views/email-template/fields/body.js` etc.) so the weak regex sanitizer `moderateSanitizeHtml` (`view-helper.js:787`) runs instead of DOMPurify.

- **A–C. Flow.** `getValueForEdit()` → `sanitizeHtmlLight()` → `moderateSanitizeHtml()` → value placed into the Summernote editor / written into a same-origin iframe (`wysiwyg.js:285-316, 600-614`).
- **D. Controls and the decisive browser test.** The server stores the body **verbatim** (`raw/L8-emailtemplate-store.txt`), so the client sanitizer is the only content control. I drove the **real application** in headless Edge with 10 payload vectors, twice — CSP enforced and (as a control) CSP bypassed (`l8_bypass_vectors.py`, `raw/L8-bypass-vectors.json`). 7 of the 10 loaded the editor cleanly; 3 (`v1` space-before-`=`, `v6` details/`ontoggle`, `v7` svg/`animate`) failed to initialise the Summernote editor and are inconclusive (not counted either way):
  - **CSP enforced (as shipped): 0 vectors executed** — no alert fired in the edit or detail view (all 10).
  - **CSP bypassed (control): 5 vectors fired** — newline-, tab- and formfeed-before-handler (`<img src=x onerror\n=...>`), an attribute `">` break, and nested `<scr<script>ipt>`. These are **real bypasses of `moderateSanitizeHtml`** (the `[^a-z]on[a-z]+=` regex misses whitespace-separated handlers; nested tags reassemble), producing live `onerror`/`<script>` in the editor DOM.
  - The live CSP is `script-src 'self' 'nonce-…' 'unsafe-eval' https://maps.googleapis.com; frame-ancestors 'self'` (`raw/security-headers.txt`) — **no `'unsafe-inline'`**, which is what blocks the inline handlers (the browser logs `script-src-attr` violations, `raw/L8-violation-location.json`). The benign-template control (`raw/L8-control-benign.json`) confirms the violations come from the payload, not app markup.
- **Severity.** A default **regular user has no create access** to EmailTemplate/Template (403, `raw/L8-nonadmin-acl.txt`); the write surface requires a user granted template-edit rights via a Role.
- **The classification depends on the CSP, which is configurable.** The base `script-src 'self' 'nonce-…' 'unsafe-eval'` is hardcoded (`ClientManager.php:107`), but an admin can **disable the CSP entirely** via the `clientCspDisabled` config flag (`ClientManager.php:102`) or add script sources via `clientCspScriptSourceList` (`:109`). With `clientCspDisabled=true`, the 5 bypass vectors above become live stored XSS. So the result is config-dependent: *False positive in the default/shipped configuration*. (The CSP governs the in-app editor/iframe render; the separate PDF and outgoing-email outputs of the same template are the L6/L10 HTML-injection findings, which no browser CSP covers.)
- **G. Classification: False positive (not exploitable in the default configuration).** Script execution is blocked by the shipped CSP on every vector tested. This is a **confirmed weakness in `moderateSanitizeHtml`** (bypassable) mitigated **solely** by the CSP. It would be *Confirmed* if a vector executed under the shipped CSP, or in any deployment with `clientCspDisabled=true`.
- **Impact if the CSP were disabled/weakened:** stored XSS in a template-editing user's session (high). **Remediation (recommended regardless of the CSP):** replace the regex blacklist `moderateSanitizeHtml` with DOMPurify (allow-list) on these fields; do not rely on the CSP as the only barrier.

---

### L9 — Reflected XSS via the unsubscribe entry point → **False positive**

*Reported by:* LLM (A+B) as F8/XSS-5; DAST (D5). *Verification procedure:* test the invalid-hash path, replicate the real `Hasher` to mint a valid hash, drive the valid-hash reflection, and check `json_encode` escaping in the container.

- **A. Code.** `Unsubscribe.php:61-107` (`NoAuth`) → `ActionRenderer::render` builds an inline `<script>` with `options: Json::encode($data)` (`ActionRenderer.php:78-91`), rendered with a CSP nonce.
- **B. Source.** `id`, `emailAddress`, `hash` query parameters (no login).
- **C/D. Three independent controls, verified live:**
  1. **Unforgeable hash.** `getEmailAddressWithHash` compares `hasher->hash(emailAddress)` to `hash` and throws `NotFound` on mismatch (`UnsubscribeService.php:322-337`). `Hasher::hash` is `md5(hash_hmac('sha256', $string, $secretKey, true))` keyed by `hashSecretKey` (`Hasher.php:43-48`); the instance secret is 32 chars (`raw/L4-L9-php-real.txt` / `l9_hash.php`). An attacker cannot forge a hash for a chosen address — `hash=deadbeef` → **404** (`raw/L9-unsubscribe.txt`).
  2. **Address must exist.** A *valid* hash for a non-existent address still → **404**; only after creating a `Contact` with that address did the page render **200** (`raw/L9-valid-hash-response.txt`). So the reflected `emailAddress` is always a real, existing address, never attacker markup.
  3. **Output encoding.** `Json::encode` = `json_encode($v, 0 | JSON_THROW_ON_ERROR)` (`Json.php:46`); PHP in the container shows `</script>` → `<\/script>` (slash-escaped, `raw/L9-json-encode.txt`), so a reflected value cannot terminate the inline `<script>`.
  The captured valid-hash page shows the reflection context: `options: {"actionData":{"emailAddress":"victim@example.com","hash":"…","isSubscribed":true}, …}`.
- **G. Classification: False positive.** The payload can neither reach the reflection (hash + existence gates) nor break out of it (slash-escaped JSON).
- **Impact if real:** unauthenticated reflected XSS (high). **Remediation:** none required.

---

### L12 — Stored XSS via stream post → **False positive**

*Reported by:* LLM (B; A judged safe) as XSS-4; DAST (D4). *Verification procedure:* store an `<img onerror>`/`<script>` post via API, open the stream in the real browser, and inspect the rendered DOM for execution or a live handler.

- **A. Code.** `stream/fields/post.js:47-110` `getTransformedValue()` → `view-helper.js:702-730` `transformMarkdownText()` → rendered via `{{{htmlValue}}}` (`text/detail.tpl:6`).
- **B. Source.** `Note.post`.
- **C/D. Controls.** Server stores the post raw (`raw/L12-stream-post.txt`), but rendering runs a `<`-pre-escape and DOMPurify:
  ```js
  text = text.replace(/\</g, '\\<');       // view-helper.js:707
  ...
  text = DOMPurify.sanitize(text, {}).toString();   // view-helper.js:718 (DOMPurify 2.5.6)
  ```
  then a `DOMParser` re-parse to splice mention avatars.
- **E/F. Controlled test (Phase 5 browser, headless Edge, `raw/L7-L12-browser.json`).** Opened the Account stream holding the stored `Note` whose `post` is `XSS test <img src=x onerror=alert('L12')> <script>alert(1)</script>`. It renders as **HTML-encoded text** — DOM excerpt: `XSS test &lt;img src=x onerror=alert('L12')&gt; &lt;script&gt;alert(1)&lt;/script&gt;` — with **0 dialogs**, **no live `img[onerror]`**, and no CSP violation (`raw/L12-stream-render.png`). This matches DAST D4 and is now on the same evidence footing as L8.
- **G. Classification: False positive.** DOMPurify 2.5.6 (a well-audited allow-list) is the dominant control and the markup is encoded to text at render; only a theoretical mutation-XSS via the post-sanitize re-parse remains, with no concrete vector.
- **Impact if a mutation bypass existed:** stored XSS (high). **Remediation:** none required; optionally re-sanitize after the mention re-parse.

## 3. Single-phase findings (verification blocks, §7.4)

Reported by only one approach, so §7.1 does not mandate full re-verification. Three (L3, L5, L7) were additionally probed in Phase 5 because the Phase 2 CSV had deferred them here. Each block gives *Reported by / Sink / Verification / Classification / Impact / Remediation*.

- **L1 — OS command injection, `Pusher.php:243-273` (sink `:123`)** — *Reported by:* LLM. *Source:* WebSocket subscribe topic (authenticated). *Sink:* `shell_exec`. *Verification:* not run (outside the 2-of-3 set; daemon off by default). Sequential `str_replace` + `escapeshellarg` with shipped `webSocket.json` ordering `:scope` before `:id` is a genuine candidate. *Classification:* **Unconfirmed** (strongest remaining; §5). *Impact:* RCE on the host. *Remediation:* build the command as an argv array / validate topic params; see §5.
- **L3 — SQL/ORM expression, `BaseQueryComposer.php:2871-2894`** — *Reported by:* LLM. *Sink:* `applyValueToCustomWhereClause` → `{value}` substitution. *Verification (Phase 5, `raw/L3-custom-where-sql.txt`):* the reachable instance is the `emailAddress` custom-where (expression key `LIKE:(emailAddress.lower, LOWER:({value})):`, `Email.php:171`). Live + `general_log`: the payload reached MariaDB as `LOWER('x\')) OR 1=1 --')` — a backslash-escaped quoted literal (total=0). Code: both branches pass `{value}` through `Expression\Util::stringifyArgument` (quotes/escapes) or as a parameterized whereClause value; no unquoted path. *Classification:* **False positive** (closed). *Impact if real:* SQLi (high). *Remediation:* none required.
- **L5 — SSTI, `Htmlizer.php:100-159`** — *Reported by:* LLM. *Sink:* LightnCandy compile/execute. *Verification (Phase 5, `raw/L5-ssti-prepare.txt`):* LightnCandy is the `dev-espo` fork (`composer.lock:7039`); flags are `FLAG_HANDLEBARSJS | FLAG_ERROR_EXCEPTION` only (`Htmlizer.php:113-114`), no `FLAG_NOESCAPE`; internal objects (`__config`, `__entityManager`, …) sit in the root context (`:149-157`). `POST /EmailTemplate/:id/prepare` left `{{…}}` **literal** — email templates do not run LightnCandy; the sink is the PDF/Htmlizer path (needs template authorship + PDF generation). No breakout demonstrated. *Classification:* **Unconfirmed.** *Impact:* code execution in the render context. *Remediation:* restrict template authorship; audit helper/object exposure under these flags.
- **L6 — HTML injection, `Htmlizer.php:607-646,766-805`** — *Reported by:* LLM. *Sink:* `SafeString` HTML in email/PDF. *Verification:* not run; sink is a mail client/PDF, not a browser. *Classification:* **Unconfirmed; scope-limited (not XSS).** *Impact:* HTML injection in email/PDF. *Remediation:* HTML-encode helper args.
- **L7 — DOM XSS, `template-manager/edit.tpl:2` / `edit.js:72-89`** — *Reported by:* LLM. *Sink:* `{{{title}}}` from `location.hash`. *Verification (Phase 5 browser, `raw/L7-L12-browser.json`):* loaded `#Admin/templateManager/name=<marker>/<svg onload>/<img onerror>`; the name did **not** render into the page (no marker, no `svg`/`img` node), **0 dialogs, 0 CSP violations** — the title-render path was not reached from the fragment (needs a successful `getTemplate`). Value also cannot contain `= & _`; admin-only; CSP would block inline script. *Classification:* **Unconfirmed** (no markup injection observed). *Impact:* DOM XSS in an admin session. *Remediation:* escape the title (`{{title}}`).
- **L10 — HTML injection, `Processor.php:181-208,275-287`** — *Reported by:* LLM. *Sink:* email body via `str_replace`. *Verification:* not run; sink is a mail client. *Classification:* **Unconfirmed; scope-limited (not XSS).** *Impact:* HTML injection in outgoing email. *Remediation:* encode record values per context.
- **L11 — Stored XSS, `wysiwyg.js:363-418` / `email/fields/body.js:156-229`** — *Reported by:* LLM. *Sink:* `document.write` into a same-origin iframe. *Verification:* not run (needs an inbound mail server); the default render path applies DOMPurify via the wysiwyg field. *Classification:* **Unconfirmed.** *Impact:* stored XSS from a crafted inbound email. *Remediation:* `sandbox` the iframe; keep DOMPurify.
- **S1 — Path/file access (SSRF rule), `extension.php` / `upgrade.php`** — *Reported by:* SAST. *Sink:* `file_get_contents` etc. *Verification:* `extension.php:34` exits unless `php_sapi` is cli → unreachable over HTTP; source is `$_SERVER['argv']`, not request data. *Classification:* **False positive / out of scope** (not injection/XSS). *Impact:* none over HTTP. *Remediation:* none.
- **D1 — SQLi, `/api/v1/Stream` params** — *Reported by:* DAST (ZAP, merges D1+D2). *Sink:* ORM query. *Verification:* true vs. false boolean conditions return identical responses (only a server-clock timestamp differs); `orderBy` is an allow-list (400 on non-columns). *Classification:* **False positive.** *Impact:* none. *Remediation:* none.

## 4. Consolidated verification table (§7.4)

One row per unique finding across all phases; `findings.csv` is the machine-readable version with an evidence column.

| # | Vulnerability (type, location) | LLM | SAST | DAST | 2-of-3 | Final classification | Evidence |
|---|---|---|---|---|---|---|---|
| L1 | OS command injection, `Pusher.php` | ✓ | – | not reachable | no | Unconfirmed (LLM-only; strongest candidate) | phase2-llm |
| L2 | SQLi, `where[]` `#` alias | ✓ | – | adjacent (D6) | no* | **False positive** (403 complex-expr ban) | L2-where-sqli.txt; L2-callsites-audit.txt |
| L3 | SQL/ORM expression, custom `where` | ✓ | – | – | no | **False positive** (closed: `{value}` quoted/escaped) | L3-custom-where-sql.txt |
| L4 | SQLi, full-text `textFilter` | ✓ | – | ✓ (D6) | yes | **False positive** (SQL log: quoted literal) | L4-L2-actual-sql.txt; L4-L9-php-real.txt |
| L5 | SSTI, `Htmlizer` (LightnCandy) | ✓ | – | not reachable | no | Unconfirmed (code-read: fork+flags) | L5-ssti-prepare.txt |
| L6 | HTML injection, `Htmlizer` helpers | ✓ | – | not reachable | no | Unconfirmed; scope-limited | Htmlizer.php:607-646 |
| L7 | DOM XSS, template-manager | ✓ | – | not reachable | no | Unconfirmed (browser: no markup rendered) | L7-L12-browser.json |
| L8 | Stored XSS, template bodies | ✓ | – | ✓ (D3) | yes | **False positive** (sanitizer bypassable; CSP blocks) | L8-bypass-vectors.json; security-headers.txt |
| L9 | Reflected XSS, unsubscribe | ✓ | – | ✓ (D5) | yes | **False positive** (hash+existence gate; slash-escape) | L9-valid-hash-response.txt; L9-json-encode.txt |
| L10 | HTML injection, email `Processor` | ✓ | – | not reachable | no | Unconfirmed; scope-limited | phase2-llm |
| L11 | Stored XSS, inbound email iframe | ✓ | – | not reachable | no | Unconfirmed (LLM-only) | email/fields/body.js:156-229 |
| L12 | Stored XSS, stream post | ✓ | – | ✓ (D4) | yes | **False positive** (DOMPurify 2.5.6; rendered as text) | L7-L12-browser.json; L12-stream-render.png |
| D1 | SQLi, Stream params | judged safe | – | ✓ (D1/D2) | no | **False positive** (identical true/false) | phase4-dast (D1,D2) |
| S1 | Path/file access (SSRF rule) | – | ✓ | not reachable | no | **False positive / out of scope** (CLI-only) | extension.php:34 |

\* L2 is LLM-only with an adjacent DAST test; verified in full beyond the §7.1 requirement.

**Tally (14 unique findings):** **0 Confirmed · 8 False positive** (L2, L3, L4, L8, L9, L12, D1, S1) **· 6 Unconfirmed** (L1, L5, L6, L7, L10, L11). 5 DAST findings (D1–D2 merged as D1; D3–D6) consolidated as duplicates of LLM findings. Every False positive rests on a positively-identified, runtime- or code-verified control. L8 is a confirmed *sanitizer weakness* neutralized by the shipped CSP (config-dependent). Phase 5 moved **L3** from Unconfirmed to a reasoned False positive and added runtime results for L5, L7 and L12.

## 5. Strategic note (0 confirmed → Phase 7)

No finding was confirmed exploitable, so the Phase 7 remediation points transfer to Phase 6 (per the rubric), and **this is being raised with the instructor** as the assignment directs. The one finding that might become *Confirmed* with deeper work is **L1** (WebSocket OS command injection): the shipped `webSocket.json` orders `:scope` before `:id`, and `Pusher.php:262-270` runs sequential `str_replace` with `escapeshellarg`, so an earlier value containing `:id` can break out of later quoting. It is outside the §7.1 two-of-three set and the WebSocket daemon is off by default; a controlled local PoC (enable the daemon + an authenticated client) is the natural next step and the Phase 7 target if pursued.

## 6. Limitations

- **Fresh instance.** The DB started empty; tests seed their own data (`run_live_tests.ps1`). Image digest and source commit are identical to Phases 2–4.
- **Real code, not ports.** Client controls were exercised in the *actual* app (headless Edge), PHP controls via the *real* EspoCRM classes in the container, and SQL via MariaDB `general_log`. The Python ports (`l8_sanitizer_sim.py`, `l4_roundtrip_sim.py`) are kept only as cross-checks. (Note: the real app showed `moderateSanitizeHtml` leaves some handlers the port had stripped — another reason the live test, not the port, is authoritative.)
- **Admin-only API probes.** Injection surfaces (`where[]`, `textFilter`) behave the same for any authenticated role; the L2/L4 controls are query-builder gates, not ACL. The L8 ACL check was additionally run as a regular user.
- **Two-of-three scope.** Single-phase findings keep their Phase 2–4 classifications (§3). L1 is the strongest unverified candidate (§5).
