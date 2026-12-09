# Watch_Dawgs

Watch_Dawgs takes a software bill of materials (SBOM), finds the known vulnerabilities in it and tells you what to upgrade first. It uses public data from OSV, NVD, FIRST EPSS and CISA KEV. An LLM can explain each finding, but only from the evidence it is handed.

The idea behind it is simple. Plain code decides what matches, what ranks first and which version fixes it, so every number can be reproduced. The LLM only explains and drafts, and every claim it makes has to point back to evidence.

![Upgrade plan: one re-verified upgrade per package, ranked by risk removed](docs/images/upgrade-plan.jpg)

## What it does

1. **Matches** an SBOM (CycloneDX JSON, SPDX 2.x JSON or CSV) against OSV advisories. Versions are compared the way each ecosystem compares them (PEP 440, SemVer/npm, Maven), and aliases such as CVE, GHSA and PYSEC are grouped into one finding.
2. **Ranks** each finding with a versioned scoring policy: CVSS × EPSS/KEV × asset context. You can see every input and assumption behind a score.
3. **Plans** the smallest upgrade for each package. The target version is checked again against every advisory until it is clean, and upgrades are ordered by how much risk they remove.
4. **Tracks** the fix in a ticket workflow with roles. An approval needs a second person, `VERIFIED` needs a new scan that proves the fix, and the audit trail is append-only.
5. **Explains** a finding with Gemini's free tier. The model gets a fixed evidence pack (facts written by code plus the text of the matched advisories) and no tools. Code writes the fix, and a checker must pass the answer, or a template report is shown instead.

## Results

Full details are in [docs/evaluation.md](docs/evaluation.md).

| What | Result |
|---|---|
| Matcher vs. the OSV.dev oracle | 4,000 queries aimed at range edges: precision **1.000**; recall **1.000** for Maven and **0.985** for PyPI. The only real misses are old PyPI versions that don't follow PEP 440, which the matcher refuses to guess. |
| Retrieval comparison (78k chunks) | Vector search filtered by package reached R@10 **0.933**. Postgres full-text got 0.857 and an RRF hybrid 0.917. Postgres full-text ranking has no IDF, so it isn't BM25. |
| Red team (CI) | 6 prompt injections, each fed to a model that obeys them: **0** reached a served report. One known gap is written up. |
| Live Gemini (`gemini-3.5-flash`) | On the 29 Nov rerun, all 10 fresh answers were verified on the first attempt (18 of 20 findings were served, 8 of them from cache). 2 of 12 live calls timed out at 60 s. In the live red team, 0 of 6 injections leaked, and 5 of the 6 were tested against live answers. |
| KEV forecast (ML experiment) | Built point-in-time and tested for leakage. No model beat EPSS reliably: logistic regression's lead in AP has a 95% confidence interval that includes zero. So nothing ships, and the negative result is published in the [model card](docs/model_card.md). |
| Self-scan | Watch_Dawgs scanned its own 116 dependencies. That found `pip 24.0` (6 advisories) and a matcher bug on Next.js npm ranges; both are fixed, and it now reports 0 findings. |
| Clean clone | Install, tests, ingest, scan, evaluation and the web build all work from a fresh clone. |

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

[docs/architecture.md](docs/architecture.md) covers the components, data model, design decisions and failure modes. [docs/threat_model.md](docs/threat_model.md) covers security.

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

- `samples/demo-sbom.cdx.json` also has npm packages. Run `ingest osv npm` first (about 230 MB).
- `ingest nvd <sbom>` adds CVSS scores from NVD. It's optional and rate limited. Without it, CVSS comes from OSV vectors and GHSA labels.
- The evaluations are `watch-dawgs eval matcher | sensitivity | retrieval | agent | ml`. `ml` needs `pip install -e .[ml]`. See [docs/evaluation.md](docs/evaluation.md).

## Run the full stack

1. Copy `.env.example` to `.env`, which Git ignores. The CLI, the API server and Alembic all read it, and variables already set in your shell take priority.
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

   **Optional: use an NVIDIA GPU.** Install `onnxruntime-gpu` in place of `onnxruntime` first. On an RTX 3050 Laptop GPU, embedding ran at 679 chunks/s against 50 on the CPU, and the vectors were the same (cosine ≥ 0.999999). A full build took 150 s.

   ```powershell
   .venv\Scripts\pip uninstall -y onnxruntime
   .venv\Scripts\pip install "onnxruntime-gpu[cuda,cudnn]==1.32.0"
   ```

   - The second command also downloads the CUDA 13 and cuDNN 9 runtime packages, about 1.5 GB.
   - `index build` prints the device it used, and falls back to the CPU when CUDA isn't available.
   - Search queries always run on the CPU.
   - A later `pip install -e .` brings the CPU `onnxruntime` back. If that happens, run `pip uninstall -y onnxruntime onnxruntime-gpu`, then the two commands above again.

4. Start the API. Its docs are at http://127.0.0.1:8000/docs.

   ```powershell
   .venv\Scripts\uvicorn watch_dawgs.api:app --host 127.0.0.1 --port 8000
   ```

5. Start the UI. The first time, run `npm install` in `apps\web`.

   ```powershell
   npm --prefix apps/web run dev
   ```

6. Open http://localhost:3000.

7. Optional: with the stack running and the user `analyst1` added, run the browser checks. They use your installed Chrome, so nothing extra is downloaded.

   ```powershell
   npm --prefix apps/web run e2e
   ```

A few notes:

- **Gemini is optional.** Put your `GEMINI_API_KEY` in `.env`.
  - The default model is `gemini-3.5-flash`; change it with `GEMINI_MODEL`. Retired models return HTTP 404, and the UI shows Google's reason.
  - Set `GEMINI_FALLBACK_MODEL` (for example `gemini-3.5-flash-lite`) to get a second try when the main model fails. It uses the same key, because free-tier quotas are counted per model. The report says which model answered.
  - With no key, or when both models fail, you get the template report and the reason.
  - Prompts contain only public advisory text and facts written by code. Google's free-tier terms let it use prompts.
- **API tests** need `TEST_DATABASE_URL` pointing at a database whose name ends in `_test`. Without it, they are skipped.
- **`X-Actor` is a demo identity, not authentication.** Keep the API on 127.0.0.1.

## Demo walkthrough (2–4 minutes)

1. **Upload SBOM:** pick `analyst1` under "Working as" in the sidebar, then upload `samples/demo-sbom-live.cdx.json` with exposure Internet-facing and criticality `0.90`. You should see 140 findings, 10 of them P0; the **Overview** shows the combined picture.
2. **Findings:** filter to P0. Open Log4Shell (`CVE-2021-44228`) and walk through the score breakdown: the KEV override, the inputs and the `S/E/V/C` factors.
3. **Explain with AI:** point out the cited facts (F*) and evidence (E*), the fix written by code, and the reachability question. If the quota has run out, the page shows the template and says why.
4. **Upgrade plan:** show that `log4j-core 2.14.1 → 2.25.4` clears 8 findings. Create a ticket from that row.
5. **Tickets:** move it to TRIAGED, then PROPOSED. As `analyst1`, APPROVED is locked ("Needs the approver role"). Switch to `approver1`, approve it, then move it to IN_PROGRESS and FIXED.
6. **Try VERIFIED:** it's rejected, because the latest scan still has the findings. Upload `samples/demo-sbom-live-fixed.cdx.json` (Log4j at `2.25.4`). Its 8 findings resolve, and VERIFIED goes through.
7. **Close:** open the **Audit log** page (or `GET /api/v1/audit?entity=ticket`) to show the append-only trail.

| Overview | Finding with investigation | Tickets |
|---|---|---|
| ![Overview](docs/images/overview.jpg) | ![Finding](docs/images/finding-investigation.jpg) | ![Tickets](docs/images/tickets.jpg) |

## Limitations

- A finding means the vulnerable version is **present**. It doesn't mean the code is reachable or exploitable; there's no call-graph analysis.
- The demo SBOMs and the asset context (criticality, exposure, team) are made up.
- Only PyPI, npm, Maven and Go are matched. Vendor products, which make up most of KEV, aren't covered.
- The policy v1 weights are a documented judgment call, not a trained model. Changing the severity/exploit split moves about a fifth of findings to another band.
- The grounding checker verifies citations and where identifiers and versions come from. It doesn't verify that a claim is true. On a 178-claim sheet labelled by other AI models and spot-checked by hand, 97 of 98 LLM claims were supported ([evaluation §4](docs/evaluation.md)).

## Project plan

[first_master_WatchDawgs_plan.md](first_master_WatchDawgs_plan.md) has the full design, the decisions and the staged plan, with the status of each stage.

## Licence

Watch_Dawgs is licensed under the [Apache License 2.0](LICENSE). The public data it downloads (OSV, FIRST EPSS, CISA KEV and NVD) keeps its own terms; see [NOTICE](NOTICE). This product uses the NVD API but is not endorsed or certified by the NVD.
