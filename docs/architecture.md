# Watch_Dawgs architecture

This page explains how Watch_Dawgs is put together and why. The rule that shapes everything: plain code decides what matches, what ranks first and which version fixes it. The LLM only explains and drafts.

## System overview

```mermaid
flowchart LR
  subgraph Feeds["Public feeds (snapshotted, content-addressed)"]
    OSV[OSV dumps<br/>PyPI · Maven · npm]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    NVD[NVD per-CVE cache]
  end
  SBOM[CycloneDX / CSV<br/>inventory] --> PARSE[sbom.py<br/>purl + limits]
  PARSE --> MATCH[osv.py + versions.py<br/>range walk, alias groups]
  OSV --> MATCH
  MATCH --> SCORE[scoring.py<br/>policy v1 TOML]
  KEV --> SCORE
  EPSS --> SCORE
  NVD --> SCORE
  SCORE --> PLAN[planner.py<br/>re-verified upgrades]
  PLAN --> WF[workflow.py<br/>findings, tickets, audit]
  WF --> PG[(Postgres 16<br/>+ pgvector)]
  OSV --> IDX[retrieval.py<br/>chunks, FTS, vectors]
  IDX --> PG
  PG --> INV[investigate.py<br/>evidence pack → verifier]
  INV <-->|JSON only, no tools| GEM[Gemini free tier<br/>llm.py]
  PG --> API[FastAPI api.py]
  INV --> API
  API --> WEB[Next.js apps/web<br/>proxy /api]
```

## Components

| Module | Responsibility | Deterministic? |
|---|---|---|
| `feeds.py` | Download OSV, KEV, EPSS (https only), content-addressed snapshots, JSONL manifest, NVD cache with rate limit | yes |
| `sbom.py` | Parse CycloneDX JSON and CSV inventories (trust boundary: size, count and field validation) | yes |
| `versions.py` | PEP 440 (`packaging`), SemVer, npm coercion, Maven `ComparableVersion` | yes |
| `osv.py` | OSV event walk, alias union-find, group keys, range bounds | yes |
| `scoring.py`, `cvss.py` | Versioned scoring policy, CVSS v3 calculator, fallback chain, assumptions | yes |
| `planner.py` | One upgrade per component, re-matched until clean, ranked by risk removed | yes |
| `scan.py` | Scan pipeline and provenance (snapshot hashes, policy version) | yes |
| `workflow.py` | Scan reconciliation, ticket state machine, SLA, accepted-risk expiry, audit | yes |
| `retrieval.py` | Advisory chunks, Postgres FTS, pgvector exact search, RRF | yes (fixed model) |
| `investigate.py` | Evidence pack, template report, grounding verifier, LLM fallback | yes, except the LLM text |
| `llm.py` | Gemini REST adapter: quota, throttle, retries, cache | n/a |
| `api.py` | FastAPI routes, Pydantic schemas, error shape | — |
| `apps/web` | Next.js UI; proxies `/api` to FastAPI | — |

## Data model

The tables are `users`, `assets`, `scans`, `findings`, `tickets`, `ticket_findings`, `ticket_events` (append-only), `audit_log` (append-only), `advisories`, `advisory_chunks` (a `tsvector` and a `vector(384)` per chunk) and `corpus_builds`. Two Alembic migrations create them. The feed snapshots stay on disk in `data/raw/` and never change; they are the source of truth.

A **finding** is identified by its asset, ecosystem, package and vulnerability group. The version isn't part of that key, so if you upgrade and the package is still affected, it's the same finding and it stays open. A finding is resolved by the first scan that no longer contains it.

## Design decisions

| # | Decision | Why | Rejected alternative | Evidence |
|---|---|---|---|---|
| 1 | OSV bulk dumps are the only matching path; the OSV.dev API is an oracle only | Offline, reproducible, one canonical path | Live API matching; NVD CPE matching | 4,000-query oracle eval: precision 1.000 |
| 2 | Own SemVer/npm/Maven comparators; `packaging` for PEP 440 | The hardest correctness area, tested directly against Maven's own ordering suite | `univers` or a scanner as fallback | 165 tests; npm coercion found by the self-scan |
| 3 | Risk is a versioned TOML policy, never ML | Explainable, reproducible, auditable; a weight change is a new version | Learned score | Sensitivity: the severity/exploit split moves 19–25% of bands |
| 4 | `VERIFIED` only after a re-scan, and approver ≠ author | A human "fixed" is a claim; a re-scan is evidence | Manual close | API end-to-end tests |
| 5 | `audit_log` and `ticket_events` append-only via Postgres triggers | Tamper evidence that does not depend on app code | App-level discipline | Test: an UPDATE raises "append-only" |
| 6 | One Postgres for relational data, FTS and vectors; exact vector scan | No extra store; 0.24 s per query at 78k chunks; reproducible evals | Separate vector DB; HNSW | Retrieval ablation |
| 7 | Ranked search = vector + structured pre-filter | Postgres `ts_rank_cd` has no IDF (not BM25); unweighted RRF scored below vector alone | Hybrid by default | R@10 0.837 vs. 0.233 (FTS) vs. 0.777 (hybrid) |
| 8 | The LLM gets no tools; code builds the evidence pack and writes the fix | The evidence per finding is fully determined; no agency means no excessive agency | Function calling with a tool allowlist | Red-team suite: 0/6 injections served |
| 9 | Identifiers and versions must come from structured data, not advisory text | The attacker writes the advisory text | "Appears in evidence" check | Red team caught the first verifier accepting injected `9.9.9` |
| 10 | Gemini free tier over plain REST, cached, fail fast on quota | No SDK dependency; quota is scarce | SDK; blind retries | The live run spent 80 attempts before the fix |
| 11 | Next.js proxies `/api`; demo `X-Actor` identity | No CORS; the API stays on 127.0.0.1 | Public API with CORS | Browser walkthrough |

## Failure modes and how they surface

| Condition | Behaviour |
|---|---|
| Feed snapshot missing for an ecosystem in the SBOM | CLI error / HTTP 503 `feed_unavailable` naming the `ingest` command. Nothing is saved. |
| Version unparseable for its ecosystem | Counted as `unevaluated_ranges` on the scan, never silently matched or dropped |
| Malformed OSV record | Quarantined and counted |
| Search corpus not built | HTTP 503 `corpus_not_built` on evidence and investigate |
| No Gemini key, quota spent, 503, timeout, blocked answer | Template report served, with `fallback_reason` (Google's message, key redacted) |
| LLM answer fails grounding twice | Template served; the problems are recorded in the audit row |
| Illegal ticket transition or wrong role | HTTP 409 / 403 / 422 with a specific `code`; the UI shows the message |
| Upload over 20 MB, wrong content type, bad JSON or CSV | HTTP 413 / 415 / 422 `invalid_inventory` |
| Partial SBOM uploaded for an asset | Findings missing from it are marked resolved (a known limitation) |

## Known shortcuts

These are deliberate. Each one is marked with a `shortcut:` comment in the code that says when to revisit it.


- The matcher parses the whole OSV dump on each scan: about 7 s for PyPI + Maven, plus about 30 s for npm.
- Scans run inside the upload request rather than on a job queue.
- No HNSW index; corpus chunks are split at a fixed size.
- The NVD cache is per-CVE files; CVSS v3.0 uses the v3.1 rounding.
- The `X-Actor` header is a demo identity, not authentication.
