# Watch_Dawgs evaluation results

All numbers below come from real runs on 28 November 2026. The commands to reproduce them are listed under each section.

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

`eval matcher` sends package names and versions to api.osv.dev. Do not point it at a private SBOM.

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

## 3. Calibration against KEV — deferred to Stage 9

Rank agreement with KEV must be measured on time-held-out CVEs. Today's EPSS scores already reflect observed exploitation, which overlaps with KEV membership, so an AUC on the current snapshot would be leaky and would overstate the policy. Calibration will run with dated historical EPSS files in Stage 9.
