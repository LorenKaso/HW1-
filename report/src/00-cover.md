<div class="cover">
<div style="font-size:10pt;color:#5b6472;letter-spacing:.04em;margin-bottom:6mm">HOME ASSIGNMENT 1 · FINAL REPORT</div>
<h1 id="cover">LLM-Assisted Detection and Verification of Injection and XSS Vulnerabilities</h1>
<div class="subtitle">Target application: EspoCRM 9.0.0 (open-source CRM, PHP) · commit <code>edc39c2</code></div>
<table>
<tr><th style="width:32%">Instructor</th><td>David Movshovitz</td></tr>
<tr><th>Submitted by</th><td>Itav Nissim – ID 322713488<br>Loren Kaso – ID 319050027</td></tr>
<tr><th>Date</th><td>2 December 2026</td></tr>
<tr><th>Application version</th><td>EspoCRM 9.0.0, tag <code>9.0.0</code>, commit <code>edc39c229c67cfe2198bed98a229a3719aeb01b2</code></td></tr>
<tr><th>Approaches</th><td>LLM: Claude Opus 5.5 · SAST: Semgrep CE 1.186.0 · DAST: OWASP ZAP 2.17.0 + manual testing</td></tr>
<tr><th>Result</th><td>13 unique findings: <b>3 Confirmed</b> (L1, L7, L10), 8 False positive, 2 Unconfirmed. All three confirmed findings fixed and re-tested.</td></tr>
</table>
<p class="note" style="margin-top:10mm;width:75%">All testing was done on a local Docker instance bound to 127.0.0.1. No production system was touched.</p>
</div>

@@pagebreak

@@toc
