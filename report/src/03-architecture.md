# 3. Application Architecture and Attack Surface {#s3}

<div class="box">
<p>This section reproduces the Phase 1 deliverable (<code>phase1-recon/Phase1_Section3_EspoCRM.html</code>). It covers the attack-surface summary (§3.0), the architecture diagram, the technology stack and the components and endpoints (§3.1), 15 user-controlled inputs (§3.2), and 10 source-to-sink flows, F1–F10 (§3.3). In Phase 1 no flow is called a vulnerability: each one marks an area to investigate. The outcomes are in §7.</p>
<p><b>Changes made for the final report.</b> Two statements were updated. (1) The "Install / run" row now names the deployment that was actually used: <code>phase4-dast/compose.yaml</code> with MailHog, not the planned GreenMail container (see §2.3). (2) Phase 1 said that Backbone's decoding of route parameters was still "to confirm in the browser". That was confirmed in Phase 5 (Appendix E, <code>L7-backbone-decode.txt</code>). Nothing else was changed.</p>
<p><b>How each flow ended</b> (from §7): F1 → L2 and L3, False positive. F2 → no LLM finding; the ZAP alert D1 is a False positive. F3 → L4, False positive. F4 → L12, False positive. F5 → L8, False positive (blocked by the CSP). F6 → L11, False positive. F7 → L5, Unconfirmed. F8 → <b>L7, Confirmed</b> (HTML injection). F9 → <b>L1, Confirmed</b> (OS command injection). F10 → L9, False positive. The third confirmed finding, <b>L10</b>, comes from a flow that Phase 1 had removed (record values → email template, the former F11). Both LLM runs found it again on their own.</p>
</div>

@@phase1
