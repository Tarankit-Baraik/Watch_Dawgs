# Watch_Dawgs

Deterministic vulnerability triage and remediation planning from SBOMs and public vulnerability intelligence (OSV, NVD, EPSS, CISA KEV).

**Thesis:** the LLM explains and drafts; deterministic code decides what matches, what ranks first and which version fixes it. See [first_master_WatchDawgs_plan.md](first_master_WatchDawgs_plan.md) for the full design and the staged execution plan.

## Status

Core slice (plan stages 1–4, CLI only): ecosystem version comparators (PEP 440, SemVer, Maven), OSV range matching with alias grouping, feed snapshots with a provenance manifest, the versioned scoring policy, and the fix planner. Postgres, API, retrieval, the agent and the UI come next.

## Quickstart

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest
```

```powershell
.venv\Scripts\watch-dawgs ingest kev
.venv\Scripts\watch-dawgs ingest epss
.venv\Scripts\watch-dawgs ingest osv PyPI Maven npm
.venv\Scripts\watch-dawgs ingest nvd samples/demo-sbom.cdx.json
.venv\Scripts\watch-dawgs scan samples/demo-sbom.cdx.json --exposure internet --criticality 0.9 --json out/demo-report.json
```

- `ingest nvd` is rate limited (about 6 s per CVE without a key). Set `NVD_API_KEY` to go faster. It is optional: without it, CVSS falls back to OSV vectors and GHSA labels.
- Snapshots go to `data/` (ignored by Git), set by `WATCH_DAWGS_DATA`. Every run is logged in `data/ingest_runs.jsonl`.
- The scoring policy is `src/watch_dawgs/policies/scoring_v1.toml`. Pass `--policy` to try another version.

## Limits

A finding means the vulnerable version is **present**, not that it is reachable or exploitable. The demo SBOM and asset context are synthetic. Only PyPI, npm, Maven and Go are matched.
