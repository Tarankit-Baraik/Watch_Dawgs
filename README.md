# Watch_Dawgs

Vulnerability triage and remediation planning from SBOMs and public vulnerability intelligence (OSV, NVD, FIRST EPSS, CISA KEV), with evidence-bound LLM explanations.

**Thesis:** the LLM explains and drafts; deterministic code decides what matches, what ranks first and which version fixes it. Every number is reproducible, and every AI claim traces to evidence.

![Upgrade plan: one re-verified upgrade per package, ranked by risk removed](docs/images/upgrade-plan.jpg)

## What it does

1. **Matches** an SBOM (CycloneDX JSON or CSV) against OSV advisories with ecosystem-specific version comparators (PEP 440, SemVer/npm, Maven), and groups aliases (CVE, GHSA, PYSEC) into one finding.
2. **Ranks** each finding with a versioned, explainable policy (CVSS × EPSS/KEV × asset context). Every input and assumption is shown.
3. **Plans** the smallest upgrade per package. The target is re-checked against every advisory until it is clean, and upgrades are ranked by the risk they remove.
4. **Tracks** remediation in a role-checked ticket workflow. Approvals need a second person, and `VERIFIED` needs a re-scan, not a claim. The audit trail is append-only.
5. **Explains** a finding from a fixed evidence pack (code-written facts plus the matched advisories' text) using the Gemini free tier. The model gets no tools, the fix is written by code, and a deterministic verifier must pass or a template is served instead.

## Results (details in [docs/evaluation.md](docs/evaluation.md))

| What | Result |
|---|---|
| Matcher vs. the OSV.dev oracle | 4,000 boundary-heavy queries: precision **1.000**; recall **1.000** for Maven and **0.985** for PyPI. All real misses are legacy non-PEP 440 versions, which are deliberately not guessed. |
| Retrieval ablation (78k chunks) | Vector + package pre-filter R@10 **0.933**, beating Postgres full-text (0.857) and RRF hybrid (0.917). Full-text ranking has no IDF, so it is not BM25. |
| Red team (CI) | 6 prompt injections met by an obedient model: **0** reached a served report. One known gap is documented. |
| Live Gemini (`gemini-3.5-flash`) | 29 Nov rerun: 10 fresh answers, all verified on the first attempt (18/20 findings served, 8 from cache); 2 of 12 live calls timed out at 60 s. Live red team: 0/6 injections leaked, 5 of them against live answers. |
| KEV forecast (ML lane) | Point-in-time, leakage-tested. No model beat EPSS reliably: logistic regression's AP lead has a 95% CI that includes zero. So nothing ships, and the negative result is published ([model card](docs/model_card.md)). |
| Self-scan | 116 of its own dependencies: fixed `pip 24.0` (6 advisories) and a matcher bug on Next.js npm ranges. Now 0 findings. |
| Clean clone | Install, tests, ingest, scan, eval and web build reproduce from a fresh clone. |

## Architecture

```mermaid
flowchart LR
  SBOM[SBOM / CSV] --> M[Matcher<br/>OSV dumps + comparators]
  M --> S[Scorer<br/>policy v1]
  S --> P[Fix planner]
  P --> W[Tickets + audit<br/>Postgres]
  F[KEV · EPSS · NVD] --> S
  R[Advisory corpus<br/>FTS + pgvector] --> I[Investigation<br/>evidence pack → verifier]
  W --> I
  I <-->|JSON, no tools| G[Gemini]
  W --> A[FastAPI] --> UI[Next.js]
  I --> A
```

More detail: [docs/architecture.md](docs/architecture.md) (components, data model, design decisions, failure modes) and [docs/threat_model.md](docs/threat_model.md).

## Quickstart (CLI only, about 5 minutes)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest
.venv\Scripts\watch-dawgs ingest kev
.venv\Scripts\watch-dawgs ingest epss
.venv\Scripts\watch-dawgs ingest osv PyPI Maven
.venv\Scripts\watch-dawgs scan samples/demo-sbom-live.cdx.json --exposure internet --criticality 0.9
```

- `samples/demo-sbom.cdx.json` also has npm components; run `ingest osv npm` first (about 230 MB).
- `ingest nvd <sbom>` adds NVD CVSS scores. It is optional and rate limited; without it, CVSS comes from OSV vectors and GHSA labels.
- Evaluations: `watch-dawgs eval matcher | sensitivity | retrieval | agent | ml` (`ml` needs `pip install -e .[ml]`) (see [docs/evaluation.md](docs/evaluation.md)).

## Run the full stack

1. Copy `.env.example` to `.env` (git-ignored). The CLI, the API server and Alembic read it, and your shell's variables win.
2. Start Postgres and set up the database:

   ```powershell
   docker compose up -d db
   .venv\Scripts\alembic upgrade head
   .venv\Scripts\watch-dawgs users add analyst1 analyst
   .venv\Scripts\watch-dawgs users add approver1 approver
   ```

3. Build the search corpus. It needs the ingest step from the Quickstart, and it takes about 30 minutes on a laptop CPU.

   ```powershell
   .venv\Scripts\watch-dawgs index build
   ```

   **Optional: use an NVIDIA GPU.** Swap in `onnxruntime-gpu` first. On an RTX 3050 Laptop GPU, embedding ran at 679 chunks/s against 50 on the CPU, and the vectors were the same (cosine ≥ 0.999999).

   ```powershell
   .venv\Scripts\pip uninstall -y onnxruntime
   .venv\Scripts\pip install "onnxruntime-gpu[cuda,cudnn]==1.32.0"
   ```

   - The second command also installs the CUDA 13 and cuDNN 9 runtime wheels, about 1.5 GB.
   - `index build` prints the device it used. It falls back to the CPU when no CUDA provider is available.
   - Search queries always run on the CPU.
   - A later `pip install -e .` brings back the CPU `onnxruntime`. If that happens, run `pip uninstall -y onnxruntime onnxruntime-gpu`, then the two commands above again.

4. Start the API (docs at http://127.0.0.1:8000/docs):

   ```powershell
   .venv\Scripts\uvicorn watch_dawgs.api:app --host 127.0.0.1 --port 8000
   ```

5. Start the UI. The first time, run `npm install` in `apps\web`.

   ```powershell
   npm --prefix apps/web run dev
   ```

6. Open http://localhost:3000.

- **Gemini (optional):** put `GEMINI_API_KEY` in `.env`.
  - Default model: `gemini-3.5-flash`. Override with `GEMINI_MODEL`; retired models return HTTP 404, and the UI shows Google's reason.
  - `GEMINI_FALLBACK_MODEL` (for example `gemini-3.5-flash-lite`, about 1.5 s per probe) is tried once when the primary model fails. It uses the same key, because free-tier quotas are per model. The report records which model answered.
  - Without a key, or when both models fail, explanations use the template and say why.
  - Prompts carry public advisory text and code-written facts only. Free-tier terms let Google use prompts.
- **API tests:** they need `TEST_DATABASE_URL` pointing at a database whose name ends in `_test`. Without it they are skipped.
- **Identity:** `X-Actor` is a demo identity, **not authentication**. Keep the API on 127.0.0.1.

## Demo walkthrough (2–4 minutes)

1. **Overview:** set "Acting as" to `analyst1` and upload `samples/demo-sbom-live.cdx.json` with exposure `internet` and criticality `0.9`. You should see 140 findings, 10 of them P0.
2. **Findings:** filter to P0. Open Log4Shell (`CVE-2021-44228`) and show the score breakdown: KEV override, inputs, and the `S/E/V/C` factors.
3. **Explain this finding:** point out the cited facts (F*) and evidence (E*), the code-written fix, and the reachability question. If quota is out, the template is served and the page says why.
4. **Upgrade plan:** show that `log4j-core 2.14.1 → 2.25.4` clears 8 findings. Create a ticket from that row.
5. **Tickets:** move it to TRIAGED, then PROPOSED. Try APPROVED as `analyst1` and show the role error. Switch to `approver1` and approve, then move it to IN_PROGRESS and FIXED.
6. **Try VERIFIED:** it is rejected because the latest scan still has the findings. Upload `samples/demo-sbom-live-fixed.cdx.json` (Log4j at `2.25.4`); its 8 findings resolve and VERIFIED succeeds.
7. **Close:** open `GET /api/v1/audit?entity=ticket` and show the append-only trail.

| Overview | Finding with investigation | Tickets |
|---|---|---|
| ![Overview](docs/images/overview.jpg) | ![Finding](docs/images/finding-investigation.jpg) | ![Tickets](docs/images/tickets.jpg) |

## Limitations

- A finding means the vulnerable version is **present**, not that it is reachable or exploitable. There is no call-graph analysis.
- The demo SBOMs and asset context (criticality, exposure, team) are synthetic.
- Only PyPI, npm, Maven and Go are matched; vendor products (most of KEV) are not covered.
- Policy v1 weights are a documented judgment, not a trained model. The severity/exploit split moves about a fifth of findings across a band.
- The grounding verifier checks citations and where identifiers and versions come from, not semantic truth. A human-reviewed sample is still pending.

## Project plan

[first_master_WatchDawgs_plan.md](first_master_WatchDawgs_plan.md) has the full design, decisions and staged execution plan, with status.
