# Watch_Dawgs threat model (as built)

This page lists what an attacker could go after, which inputs we trust, and the control that stands in each attacker's way. Every control here exists in the code today, and each row names the test or check that shows it works.

## Assets and trust boundaries

- **Assets:** the inventory (which software an organization runs), findings and priorities, ticket decisions (especially accepted risk), the audit trail, and API keys (Gemini, NVD).
- **Untrusted inputs:**
  - uploaded SBOM/CSV files;
  - OSV/GHSA advisory **text** (anyone can publish an advisory);
  - LLM output;
  - HTTP request fields.
- **Trusted inputs:** structured OSV range data, KEV and EPSS values, the scoring policy file, and code-written facts.
- **Outbound traffic:** feed downloads (https allowlist of fixed URLs), NVD (CVE IDs validated by regex), Gemini (one fixed endpoint), and OSV.dev in `eval matcher` only.

## Threats, controls and evidence

| Threat | Control (as built) | Evidence | Residual risk |
|---|---|---|---|
| Prompt injection in advisory text | Evidence is delimited and escaped; the system prompt treats it as data; the model has **no tools**; the fix is written by code; the verifier rejects identifiers and versions not in structured data, plus URLs, markdown images and HTML | `tests/test_investigate.py` red team: 6 injections, 0 served | A plausible false claim that cites real evidence passes. Mitigated by no tools and by approval of ACCEPTED_RISK by a second human. |
| Excessive agency | No function calling; LLM output is data that is verified before it is shown; it never triggers an action | Investigate endpoint test: ticket count unchanged | — |
| Exfiltration through rendered output | URLs, markdown images and HTML are rejected; the template strips links; the UI renders text, never HTML | Verifier tests | — |
| Malicious SBOM upload | 20 MB cap (streamed, 413), component cap, CycloneDX/CSV schema checks, purl validation, no execution | `tests/test_sbom.py`, API tests | — |
| Privilege misuse | Role checks and approver ≠ author in the service layer; reasons required; accepted risk expires within 365 days | `tests/test_workflow.py`, API tests | Identity is the `X-Actor` header: a demo, not authentication. Keep the API on 127.0.0.1. |
| Tampering with history | `audit_log` and `ticket_events` reject UPDATE, DELETE and TRUNCATE via triggers | API test asserts "append-only" | A database superuser can drop the triggers |
| SQL injection | SQLAlchemy parameterized queries only; no LLM-generated SQL | Code review | — |
| SSRF / feed spoofing | Feed URLs are constants; https only (`open_url` refuses other schemes); CVE IDs are validated before reaching NVD URLs | `test_non_https_feed_url_refused`, NVD test | — |
| Secret leakage | Keys come from `.env` or the environment (git-ignored); the Gemini key is sent in a header and redacted from error messages; never logged; never in `NEXT_PUBLIC_*` | `tests/test_llm.py` | `.env` is plaintext on disk |
| Data sent to a hosted LLM | Prompts carry public advisory text and code-written facts only: no SBOMs, app or team names, or internal URLs | `build_pack` facts; the investigate API test asserts the asset name never appears in a prompt | Free-tier terms allow Google to use prompts |
| Stale intelligence | Snapshot ages are shown in the UI and API; scans record snapshot hashes | Overview page | — |
| False certainty | Assumptions are listed per finding; unevaluated ranges are counted; "present, not exploitable" is stated in reports | Template open question | No reachability analysis |
| Supply chain of this project | Self-scan of 116 of its own components (PyPI + npm); fixed `pip` 24.0 (6 advisories) | `docs/evaluation.md` §6 | Lockfiles pin npm; Python deps use minimum versions |
