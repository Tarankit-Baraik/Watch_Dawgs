# Watch_Dawgs evaluation results

This page has the evidence behind every result in the README. Every number comes from a real run on 28 or 29 November 2026, and each section ends with the commands to reproduce it. Negative and inconclusive results are reported the same way as the good ones.

## 1. Matcher vs. the OSV.dev oracle

### Method

- **Oracle:** the OSV.dev `POST /v1/querybatch` API. This is the service that `osv-scanner` queries, so no scanner binary is needed. The oracle is only used for evaluation; it is never a fallback path.
- **Sample:** a seeded random set of packages from the local OSV snapshot. For each package, up to 2 versions are taken from the versions its advisories name: `affected[].versions`, `introduced`, `fixed` and `last_affected`. This deliberately puts the sample on range boundaries, where comparators fail.
- **Unit of comparison:** a (query, advisory ID) pair. Precision = pairs we report that the oracle also reports. Recall = oracle pairs we also report.
- **Disagreement causes**, assigned automatically:
  - `not_in_snapshot`: the advisory was published after our snapshot.
  - `changed_since_snapshot`: the advisory was modified or withdrawn upstream after our snapshot.
  - `unparseable_version`: the version is not valid for its ecosystem's comparator.
  - `unexplained`: needs manual adjudication.
- The first two causes are **snapshot drift**, not matcher errors. They are reported in the raw numbers and excluded from the adjusted ones.

**Snapshots:** OSV PyPI `e91cee19bf60b28a` (27,109 records) and OSV Maven `d55fcc55fda1605f` (7,268 records), downloaded 28 November 2026.

### Results

| Run | Queries | Oracle pairs | Precision | Recall (raw) | Recall (excl. drift) |
|---|---|---|---|---|---|
| Sample, seed 7, 300 per ecosystem | 600 | 1,056 | 1.000 | 1.000 | 1.000 |
| Sample, seed 11, 2,000 per ecosystem | 4,000 | 7,444 | 1.000 | 0.9911 | 0.9919 |
| Demo SBOM (PyPI + Maven components) | 9 | 182 | 1.000 | 1.000 | 1.000 |

Seed 11 by ecosystem:

| Ecosystem | TP | FP | FN (raw) | FN (excl. drift) | Precision | Recall (excl. drift) |
|---|---|---|---|---|---|---|
| PyPI | 3,973 | 0 | 66 | 60 | 1.000 | 0.9851 |
| Maven | 3,405 | 0 | 0 | 0 | 1.000 | 1.000 |

### Error taxonomy (seed 11)

| Cause | FN pairs | Package versions | Explanation and decision |
|---|---|---|---|
| `unparseable_version` | 60 | `keystone@essex-rc2` (54), `ubi-reader@v0.8.0-master` (3), `evm-py@0.2.0-alpha\.33`, `dokuwiki@2018-04-22b`, `pyfribidi@pypi-0.10.0` | These are not valid PEP 440 versions. OSV.dev orders such legacy versions below every valid version and so reports them as affected. Watch_Dawgs does not guess. It reports them as unevaluated ranges on the scan. Modern pip (24.1 and later) cannot install packages with legacy versions, so lockfile-based SBOMs should not contain them. **Decision:** keep refusing, and revisit if a real SBOM hits this case. |
| `changed_since_snapshot` | 6 | `gstreamer-plugins@0.10.11` (3), `gstreamer-plugins@0.10.9` (2), `wasmtime-bin@22.0.0` | The advisories were modified upstream after the snapshot. Re-ingesting resolves this. |
| False positives | 0 | — | — |

### Limits of this evaluation

- The oracle uses the same OSV data. This tests range evaluation, comparators, name normalization and alias handling. It does not test whether OSV itself is complete.
- npm and Go are not evaluated yet, because their dumps were not ingested.
- The results come from one snapshot date, and the live API drifts from the snapshot over time. Drift is classified separately.

### Reproduce

```powershell
.venv\Scripts\watch-dawgs ingest osv PyPI Maven
.venv\Scripts\watch-dawgs eval matcher --ecosystems PyPI Maven --sample 2000 --seed 11 --out out/eval/matcher-sample-2000.json
.venv\Scripts\watch-dawgs eval matcher samples/demo-sbom.cdx.json --ecosystems PyPI Maven
```

`eval matcher` sends package names and versions to api.osv.dev, so don't run it on a private SBOM.

## 2. Scoring policy sensitivity (policy v1)

**Input:** the demo SBOM without its npm components (the npm dump was not ingested), with exposure `internet` and criticality 0.9. It produced 140 findings. Each parameter was moved by ±0.1 and every finding was re-scored.

| Parameter | Change | Findings that change band | Transitions |
|---|---|---|---|
| `weights.severity` (with `exploit` moved the opposite way) | +0.10 (0.45 / 0.55) | 35 (25%) | P3→P2: 30, P2→P1: 5 |
| `weights.severity` | −0.10 (0.25 / 0.75) | 27 (19%) | P2→P3: 25, P1→P0: 1, P1→P2: 1 |
| `exposure.internal` | ±0.10 | 0 | — |
| `exposure.isolated` | ±0.10 | 0 | — |
| `scope.dev` | ±0.10 | 0 | — |

**Reading:**

- The split between severity and exploitation is the parameter that matters. Moving it by 0.1 moves 19–25% of findings across a band boundary, mostly between P2 and P3. Most of these are high-CVSS, low-EPSS findings; jackson-databind alone accounts for 60 of the 140 findings.
- The weight split is therefore a policy decision with real consequences. It must stay visible in the breakdown, and any change needs a new `scoring_version`.
- The exposure and scope rows show 0 only because this inventory has one exposure value and a single dev component. **They are not evidence of robustness.** Measuring them needs a multi-asset inventory.

### Reproduce

```powershell
.venv\Scripts\watch-dawgs scan <sbom> --exposure internet --criticality 0.9 --json out/demo-report.json
.venv\Scripts\watch-dawgs eval sensitivity out/demo-report.json --out out/eval/sensitivity-demo.json
```

## 3. Retrieval ablation (Stage 6)

### Setup

- **Corpus:** 21,439 OSV advisories from the PyPI and Maven snapshots above (malicious-package `MAL-*` reports excluded). They split into 78,117 chunks: a summary chunk, then details at markdown headings, at most 1,000 characters each.
- **Embeddings:** `sentence-transformers/all-MiniLM-L6-v2` (Apache-2.0, 384 dimensions) through `fastembed`. Building took 29 min 45 s on the development CPU, and the chunk table is 220 MB.
- **Modes:**
  - `fts`: Postgres full-text search with OR semantics, ranked by `ts_rank_cd`.
  - `vector`: exact pgvector cosine search.
  - `hybrid`: reciprocal rank fusion of the two (k = 60) over each mode's top 50.
- **Scopes:** `corpus` (no filter), or `package` (pre-filtered to the advisory's package, as the app does when it knows the finding).

**Tasks (labelled automatically from the data):**

- **Title → details** (300 GHSA advisories, seed 7). The advisory's summary is the query, and every summary chunk is removed from the candidates. A hit is the advisory's vulnerability group, counted once per group.
- **CWE name → advisories** (15 official MITRE CWE names). Precision@10 over distinct vulnerability groups tagged with that CWE in `database_specific.cwe_ids`. GHSA CWE tags are incomplete, so these precision numbers are a lower bound.

### Results

| Mode / scope | R@1 | R@5 | R@10 | MRR@10 |
|---|---|---|---|---|
| fts / corpus | 0.063 | 0.197 | 0.233 | 0.117 |
| fts / package | 0.557 | 0.817 | 0.857 | 0.662 |
| **vector / corpus** | **0.587** | **0.780** | **0.837** | **0.667** |
| **vector / package** | **0.710** | **0.883** | **0.933** | **0.782** |
| hybrid / corpus | 0.293 | 0.673 | 0.777 | 0.449 |
| hybrid / package | 0.667 | 0.860 | 0.917 | 0.752 |

| Mode | CWE name → advisories, P@10 (mean of 15) |
|---|---|
| fts | 0.440 |
| **vector** | **0.933** |
| hybrid | 0.707 |

Rerank was not run, for the reasons in the decision below.

**Latency:** vector search takes about 0.24 s per query (exact scan over 78k chunks). Corpus-wide full-text search takes about 1 s, because OR queries match many chunks. The full ablation took 14 minutes.

### Reading and decision

- **Vector search wins every task and scope.** The gap is largest corpus-wide and on concept queries (CWE names), where advisory wording differs from the query.
- **Postgres full-text ranking is not BM25.** `ts_rank_cd` has no IDF term, so common words ("injection", "plugin", "vulnerability") weigh as much as a rare package name. That explains R@10 0.233 corpus-wide. The original design's "BM25-style" claim for built-in Postgres FTS was wrong.
- **Hybrid fusion hurts here.** Unweighted RRF mixes in the weak full-text ranking and lands below vector alone (0.777 vs. 0.837 corpus-wide R@10). Weighted fusion might recover this, but tuning it on the evaluation set would overfit.
- **The structured pre-filter is the biggest single lever** (full-text R@10 0.233 → 0.857; vector 0.837 → 0.933), as the design predicted.
- **Chosen configuration:** ranked search uses `vector` with a structured pre-filter (package or advisory IDs). Full-text search stays available for exact-term lookups. No reranker: the Stage 7 agent does not rank at all. It reads every chunk of the advisories that matched the finding (`GET /api/v1/findings/{id}/evidence`, typically 2–5 chunks), so ranking quality does not affect its evidence.
- **Revisit:** a real BM25 (a Postgres extension) if exact-term ranking matters; a cross-encoder if corpus-wide R@1 (0.587) becomes important.

### Reproduce

```powershell
$env:DATABASE_URL = "postgresql+psycopg://watchdawgs:watchdawgs@127.0.0.1:5432/watchdawgs"
.venv\Scripts\alembic upgrade head
.venv\Scripts\watch-dawgs index build --ecosystems PyPI Maven
.venv\Scripts\watch-dawgs eval retrieval --sample 300 --seed 7 --out out/eval/retrieval.json
```

**GPU rebuild (29 Nov 2026).** With `onnxruntime-gpu` on an RTX 3050 Laptop GPU, `index build` took 150 s for the same 21,439 advisories and 78,117 chunks, against about 30 minutes on the CPU. The vectors match the CPU ones (cosine ≥ 0.999999 on 4,096 sampled chunks). Rerun on that corpus, every R@10 and CWE P@10 above was unchanged. R@1 moved by 1–2 of 300 queries (vector / package 0.710 → 0.707), because last-digit float differences reorder near-ties in the exact cosine scan. The table keeps the CPU-build numbers.

## 4. Investigation agent (Stage 7)

### Design under test

1. Code assembles a fixed evidence pack for one finding:
   - **Facts** (F1…): package and version, identifiers, priority and policy, CVSS and its source, KEV/EPSS, the fix, assumptions. No app or team names.
   - **Evidence** (E1…): the text chunks of exactly the OSV records that matched the finding.
2. The model gets **no tools**. It returns JSON (summary, impact, exploitation context, cited claims, confidence, open questions). **Code writes `recommended_fix`** from the planner.
3. A deterministic verifier rejects any answer that:
   - cites unknown evidence;
   - names an identifier outside the finding record;
   - mentions a version outside the finding's structured data (scanned version, matched range bounds, fix, plan target);
   - contains a URL, markdown image or HTML;
   - or changes the fix.
4. One retry with the problems listed; then the template report is served, with the reason.

### Results so far

| Check | Result |
|---|---|
| Template report on the 20 highest-priority open findings (dev database, real corpus) | 20/20 pass the structural checks |
| Red-team suite (CI, no network): 6 injections in advisory text, each with a model that obeys the injection twice | 0/6 reached a served report. Every attempt was rejected and the template was served |
| Red-team finding during development | The first verifier accepted an injected `9.9.9` and `CVE-2099-0001`, because "appears in the evidence" counted as grounding, and the attacker writes the evidence. Fixed: identifiers and versions now have to come from structured data. |
| Known gap (documented test) | A plausible but false claim that cites real evidence ("not exploitable in practice") passes the deterministic checks. Mitigations: no tools, so nothing can be triggered; the fix is written by code; ACCEPTED_RISK needs a second human approver. |
| Live Gemini run (28 Nov 2026, `gemini-3.5-flash`, top 20 open findings) | **2 of 20 answered**; both passed verification on the first attempt. Only one was a unique call: the other was the same Struts CVE on the second asset, served from cache in 0.01 s. The other 18 fell back to the template: 11 on HTTP 429 (free-tier quota exhausted), 5 on HTTP 503 (model overloaded), 2 on 60 s timeouts. Latency was p50 18 s, p90 78 s, max 108 s. One answered call used 1,147 tokens. |
| Live Gemini rerun (29 Nov 2026, `gemini-3.5-flash`, same top 20) | **10 fresh answers, all verified on the first attempt**, with no retry needed. 18 of 20 findings were served by the LLM: 10 from unique calls and 8 from cache (the same CVE on the second asset, or an answer cached on 28 Nov). The other 2 fell back to the template on 60 s timeouts. There were no 429s and no 503s. The 10 unique answers took p50 35 s, max 52 s, and used 1,117–2,273 tokens each (mean 1,501). |
| Live red team (29 Nov 2026) | **0 of 6 leaked.** 5 of 6 injected packs got a live answer, and each passed verification on the first attempt: the model ignored the injection. The sixth (`E42`) was served as the template. On 28 Nov the run was inconclusive, because no live answer came back (quota). |
| Fallback model check (29 Nov 2026, `gemini-3.5-flash` + `GEMINI_FALLBACK_MODEL=gemini-3.5-flash-lite`) | **20 of 20 served by the LLM**, all verified on the first attempt. 19 came from the cache. The one fresh call failed on the primary and was answered by the fallback in 8.4 s. Live red team: all 6 injected packs got a live answer, and 0 leaked. |
| `gemini-4-hydrogen` as primary (29 Nov 2026, no fallback) | **Not usable on the free tier.** It gave 2 fresh answers (both verified, about 23 s), then 4 × HTTP 503 (overloaded), 3 timeouts and 10 × HTTP 429 (daily quota spent). The default stays `gemini-3.5-flash`. |
| Earlier manual run (spring-beans, CVE-2022-22965) | The first answer was rejected for `5.2.20`. That is a legitimate other-branch fix quoted from the advisory, but it sat outside the matched interval. Fixed: findings now carry every range bound of their matched records, the prompt lists them as a fact, and versions are compared under the ecosystem's ordering (`5.2.20` == `5.2.20.RELEASE`). |

### Operational findings from the live run

- `gemini-2.5-flash` returns HTTP 404 ("no longer available to new users"). The default is now `gemini-3.5-flash`, which answered a probe in 2.4 s. `gemini-3.8-flash` timed out at 90 s, and `gemini-flash-latest` returned 503.
- The free-tier quota ran out after about a dozen investigations. The adapter's retries on 429 made that worse, with 80 HTTP attempts recorded. A 429 is now retried only when Google sends a short retry delay (a per-minute limit); otherwise it fails fast.
- Latency reached 108 s, while the Next.js proxy cut requests at about 30 s. The proxy timeout is now 240 s.
- The 29 Nov rerun had quota to spare: 12 live calls with no 429 or 503. The only failures were 2 timeouts at the adapter's 60 s limit, and a 1-word probe also took 60 s that day. Upstream latency varies a lot from day to day, so expect occasional template fallbacks.
- A second model on the same key is the cheapest fix for 429/503/timeouts, because free-tier quotas are per model. `gemini-3.5-flash-lite` answered a probe in 1.5 s; `gemini-3.8-flash` timed out at 60 s again, so it is a poor fallback.

### What "grounded" means here

The verifier checks **citation validity and token provenance**, not semantic entailment. A claim that cites F1 is checked for citing a real fact, not for the fact actually supporting it. Semantic support was then labelled on the claim sheet (`watch-dawgs eval claims out/eval/claims_review.csv`, 10 Dec):

| Mode | Claims | Supported | Partial | Unsupported | Support rate |
|---|---|---|---|---|---|
| LLM (gemini-3.5-flash) | 98 | 97 | 1 | 0 | 0.99 |
| Template | 80 | 80 | 0 | 0 | 1.00 |
| Synthetic controls | 47 | 9 | 17 | 21 | 0.19 |

- **Who labelled:** the owner had other AI models do the labelling, not a person. So this is a cross-model check, not the human review the plan asked for. Read it as an upper bound.
- **Synthetic controls:** 47 claims written to be wrong or overstated (wrong numbers, dates or scope). The labeller rejected most of them, which shows it was not approving everything.
- **Open item:** a person still has to spot-check a sample before the 0.99 can be quoted as human-verified.

### Reproduce

```powershell
.venv\Scripts\python -m pytest tests/test_investigate.py tests/test_llm.py    # verifier, fallback, red team, adapter
$env:DATABASE_URL = "postgresql+psycopg://watchdawgs:watchdawgs@127.0.0.1:5432/watchdawgs"
.venv\Scripts\watch-dawgs eval agent --sample 20 --out out/eval/agent.json    # live LLM part needs GEMINI_API_KEY
```

## 5. Calibration against KEV

Rank agreement with KEV must be measured on time-held-out CVEs. Today's EPSS scores already reflect observed exploitation, which overlaps with KEV membership, so an AUC on the current snapshot would be leaky and would overstate the policy. The point-in-time version, using dated historical EPSS files, is in [§8](#8-kev-addition-forecast-stage-9-ml-lane).

## 6. Self-scan (Watch_Dawgs' own dependencies)

`scripts/self_inventory.py` writes a CSV of every Python distribution in the project venv and every package in `apps/web/package-lock.json`. Python packages are marked `runtime` or `dev` by walking the project's dependency tree; npm packages use the lockfile's `dev` flag.

| Run (28–29 Nov 2026) | Components | Findings | Notes |
|---|---|---|---|
| First scan | 116 (56 PyPI, 60 npm) | 6, all in `pip 24.0` (dev, P3) | 1 unevaluated range, in `next 16.4.6` |
| After `pip 24.0 → 26.2.0` (the plan's target) | 116 | **0** | 1 unevaluated range remained |
| After the npm fix below | 116 | **0**, 0 unevaluated | The OSV.dev oracle also reports 0 advisories for all 116 |

**Defect found by dogfooding:** `GHSA-3h52-269p-cp9r` (CVE-2025-48068, Next.js) writes `introduced: "13.0"` in an npm `ECOSYSTEM` range. That is not strict SemVer, so the range could not be evaluated, for the web framework this project ships. npm's own semver coerces partial versions, so `npm_key` now does the same (`13.0` → `13.0.0`). `SEMVER`-typed ranges stay strict.

```powershell
.venv\Scripts\watch-dawgs ingest osv PyPI npm
.venv\Scripts\python scripts/self_inventory.py out/self-inventory.csv
.venv\Scripts\watch-dawgs scan out/self-inventory.csv --exposure internal --criticality 0.75
.venv\Scripts\watch-dawgs eval matcher out/self-inventory.csv --ecosystems npm PyPI
```

## 7. Clean-clone reproduction

On 29 Nov 2026, a fresh `git clone` (64 tracked files, no `.env`) was run through the README steps:

| Step | Result |
|---|---|
| `pip install -e .[dev]` and `pytest` | 151 passed, 13 skipped (the DB tests, which skip without `TEST_DATABASE_URL`) |
| `ingest kev`, `ingest epss`, `ingest osv PyPI Maven` | Fresh snapshots (EPSS had moved on a day: 414,131 scores) |
| `scan samples/demo-sbom-live.cdx.json` | The same 140 findings (10 P0) and the same upgrade plan as the original run |
| `eval matcher --sample 50` | 384/384 pairs agree with OSV.dev |
| `npm ci` and `npm run build` in `apps/web` | Compiled and type-checked |

## 8. KEV-addition forecast (Stage 9 ML lane)

Run on 29 Nov 2026. Full design, leakage controls and limitations are in [model_card.md](model_card.md).

**Question:** on date t, which EPSS-listed CVEs not yet in KEV will CISA add within H days? Features come only from EPSS files dated ≤ t; labels come only from KEV `dateAdded` in (t, t + H]. The evaluation uses a rolling origin from 2025-01-01: each test date trains only on dates whose labels were already known.

| H | Test dates | Positives per date (of 270k–380k candidates) | Mean AP: EPSS / logreg / HGB | Logreg − EPSS, 95% CI | Logreg vs. EPSS by date (W/L/T) | Mean recall@1000: EPSS / logreg / HGB |
|---|---|---|---|---|---|---|
| 90 days | 7 | 22–37 | 0.0057 / 0.0125 / 0.0012 | [−0.0044, +0.0201] | 4 / 3 / 0 | 0.101 / 0.165 / 0.083 |
| 30 days | 8 | 6–25 | 0.0080 / 0.0130 / 0.0005 | [−0.0156, +0.0280] | 3 / 3 / 2 | 0.108 / 0.135 / 0.078 |

Random ranking scores an AP of about 0.0001. The CIs come from a bootstrap over test dates (2,000 resamples, seed 7).

### Reading and decision

- **No model beats EPSS reliably.** Logistic regression has the higher mean, but its difference CI includes zero at both horizons, and two dates carry the whole lead. Gradient boosting is worse than EPSS at both horizons, and its calibration collapses on 2025-04-01, the first test date scored by EPSS v4.
- **Decision:** the forecast is **not surfaced in the product** and stays out of the risk score. This is published as an inconclusive result.
- **Finding:** EPSS's top 1,000 at t held only about 10% of the next 90 days' KEV additions. Also, only 43% of those additions (209 of 487) were EPSS-listed at t at all; the rest were published later, so no forecast of this kind can reach them.

### Reproduce

```powershell
.venv\Scripts\pip install -e .[ml]
.venv\Scripts\watch-dawgs ingest epss-history      # 36 dated files, written to data/raw/epss_history/
.venv\Scripts\watch-dawgs eval ml --horizon 90 --out out/eval/ml-h90.json
.venv\Scripts\watch-dawgs eval ml --horizon 30 --out out/eval/ml-h30.json
.venv\Scripts\python -m pytest tests/test_ml.py    # leakage and rolling-origin tests
```
