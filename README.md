# Watch_Dawgs

Deterministic vulnerability triage and remediation planning from SBOMs and public vulnerability intelligence (OSV, NVD, EPSS, CISA KEV).

**Thesis:** the LLM explains and drafts; deterministic code decides what matches, what ranks first and which version fixes it. See [first_master_WatchDawgs_plan.md](first_master_WatchDawgs_plan.md) for the full design and the staged execution plan.

## Status

Plan stages 1–5 are built:
- **CLI core:** ecosystem version comparators (PEP 440, SemVer, Maven), OSV range matching with alias grouping, feed snapshots with a provenance manifest, the versioned scoring policy, the fix planner, and evaluation commands ([docs/evaluation.md](docs/evaluation.md)).
- **Backend:** Postgres and a FastAPI API with a ticket workflow, re-scan verification and an append-only audit trail.

- **Search:** an advisory search corpus in pgvector with a finding-evidence endpoint (`watch-dawgs index build`, then `GET /api/v1/findings/{id}/evidence`).

- **Investigation:** evidence-bound explanations (`POST /api/v1/findings/{id}/investigate`), served by Gemini only when they pass a deterministic grounding verifier, and otherwise by a template.

- **Web UI:** a minimal Next.js app in `apps/web`.

## Run it live

1. Copy `.env.example` to `.env` (git-ignored) and fill in only what you use. The CLI, the API server and Alembic read it, and your shell's variables win.
2. Start Postgres and set up the database:

   ```powershell
   docker compose up -d db
   .venv\Scripts\alembic upgrade head
   .venv\Scripts\watch-dawgs users add analyst1 analyst
   .venv\Scripts\watch-dawgs users add approver1 approver
   ```

3. Ingest the feeds and build the search corpus. The corpus build takes about 30 minutes on a laptop CPU.

   ```powershell
   .venv\Scripts\watch-dawgs ingest kev
   .venv\Scripts\watch-dawgs ingest epss
   .venv\Scripts\watch-dawgs ingest osv PyPI Maven
   .venv\Scripts\watch-dawgs index build
   ```

4. Start the API (http://127.0.0.1:8000/docs):

   ```powershell
   .venv\Scripts\uvicorn watch_dawgs.api:app --host 127.0.0.1 --port 8000
   ```

5. Start the web UI. The first time, run `npm install` in `apps\web`.

   ```powershell
   npm --prefix apps/web run dev
   ```

6. Open http://localhost:3000. Set "Acting as" to `analyst1`, then upload `samples/demo-sbom-live.cdx.json` (Maven + PyPI) on the Overview page.

## Gemini (optional)

Create a key in Google AI Studio and put it in `.env` as `GEMINI_API_KEY=...`, or set it in your shell. Never commit it.

Set `GEMINI_MODEL` to a model your key can use. Retired models return HTTP 404, and the investigation then falls back to the template, showing Google's reason.

- Optional settings: `GEMINI_MODEL` (default `gemini-2.5-flash`), `GEMINI_RPM` (default 10) and `GEMINI_DAILY_LIMIT` (default 200).
- Without a key, investigations use template mode and say why.
- Prompts carry only public advisory text and finding facts: no SBOMs, app or team names, or internal URLs. Free-tier terms let Google use submitted content to improve its products.
- `watch-dawgs eval agent` measures grounding pass rates and runs the red-team set against the live model.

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

## API (Postgres + FastAPI)

```powershell
docker compose up -d db
$env:DATABASE_URL = "postgresql+psycopg://watchdawgs:watchdawgs@127.0.0.1:5432/watchdawgs"
.venv\Scripts\alembic upgrade head
.venv\Scripts\watch-dawgs users add analyst1 analyst
.venv\Scripts\watch-dawgs users add approver1 approver
.venv\Scripts\uvicorn watch_dawgs.api:app --host 127.0.0.1 --port 8000
```

- Interactive docs: http://127.0.0.1:8000/docs.
- Upload one asset's inventory as the request body: `POST /api/v1/sboms?exposure=internet&criticality=0.9`, with `Content-Type: application/json` (CycloneDX) or `text/csv`, and `X-Actor: analyst1`.
- Then use `GET /api/v1/findings`, `GET /api/v1/plans/{asset_id}`, `POST /api/v1/tickets` and `POST /api/v1/tickets/{id}/transition`.
- `X-Actor` names a seeded user. It is a demo identity, **not authentication**: keep the API on 127.0.0.1.
- `VERIFIED` is accepted only after a re-scan shows the ticket's findings are gone.
- The API tests need `$env:TEST_DATABASE_URL` set to a database whose name ends in `_test` (see `.env.example`). Without it they are skipped.

## Limits

A finding means the vulnerable version is **present**, not that it is reachable or exploitable. The demo SBOM and asset context are synthetic. Only PyPI, npm, Maven and Go are matched.
