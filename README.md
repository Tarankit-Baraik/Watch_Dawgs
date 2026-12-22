<img src="docs/readme/banner.webp" width="100%" alt="Watch_Dawgs. 315 known vulnerabilities, fix this one first. Each dot is a vulnerability in nodejs-goof, a deliberately vulnerable app with 980 packages. The red dot in the centre is CVE-2020-11023 in jquery 2.2.4, fixed in 3.5.0: the only one on CISA's list of exploited vulnerabilities, though 186 others have a higher CVSS severity.">

<div align="center">

# Watch_Dawgs

**Fix the vulnerable dependencies that matter first.**<br>Give it your software inventory (SBOM). It finds the known vulnerabilities, ranks them by real-world risk, plans the upgrades and proves each fix with a new scan.

[![CI](https://github.com/Tarankit-Baraik/Watch_Dawgs/actions/workflows/ci.yml/badge.svg)](https://github.com/Tarankit-Baraik/Watch_Dawgs/actions/workflows/ci.yml) ![Python 3.12+](https://img.shields.io/badge/python-3.12+-078048?labelColor=242424) ![PyPI, npm, Maven and Go](https://img.shields.io/badge/packages-PyPI,_npm,_Maven,_Go-078048?labelColor=242424) ![LLM key optional](https://img.shields.io/badge/LLM_key-optional-078048?labelColor=242424) [![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache_2.0-078048?labelColor=242424)](LICENSE)

[Watch](#watch) • [Features](#what-it-does) • [Screens](#screens) • [Results](#results) • [Run it](#run-it) • [Docs](#docs)

</div>

> [!IMPORTANT]
> A finding means a vulnerable version is **present**. It doesn't mean your code can be exploited: there is no reachability analysis.

<img src="docs/readme/strip-0.svg" width="100%" alt="">

## Watch

**Promo**, 36 s with sound

https://github.com/user-attachments/assets/e3145895-3e73-466f-8c42-c6008ac52dc4

**Walkthrough**, 1 min 40 s: 0:15 Overview • 0:25 Upload • 0:36 Findings • 0:44 Score • 0:56 AI explanation • 1:06 Upgrade plan • 1:16 Tickets • 1:25 Audit log • 1:30 Methodology

https://github.com/user-attachments/assets/074136e8-dcbe-483c-a68a-218952b70645

<img src="docs/readme/strip-1.svg" width="100%" alt="">

## The problem

Scanners are good at finding vulnerabilities. They leave you with a list.

<table>
<tr>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/pile.svg" width="26" align="absmiddle" alt="">&nbsp; The list is too long</h3>
One sample app has 980 packages and 315 known vulnerabilities. Attackers are known to use one of them.
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/severity.svg" width="26" align="absmiddle" alt="">&nbsp; Severity isn't urgency</h3>
101 of the 140 findings in the demo scan score CVSS 7 or more. Once exploitation counts, 14 are urgent (P0 or P1).
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/trap.svg" width="26" align="absmiddle" alt="">&nbsp; A fix can fall short</h3>
Log4j 2.15.0 fixed Log4Shell, but has 7 known vulnerabilities of its own. The upgrade that clears them all is 2.25.4.
<br><br></td>
</tr>
</table>

## What it does

<table>
<tr>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/match.svg" width="26" align="absmiddle" alt="">&nbsp; Matches versions</h3>
Reads CycloneDX, SPDX or CSV and compares versions by each ecosystem's own rules. If it can't read one, it says so.
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/rank.svg" width="26" align="absmiddle" alt="">&nbsp; Ranks by risk</h3>
Combines severity, exploitation (EPSS and CISA KEV) and how exposed the app is. Every score shows its inputs.
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/plan.svg" width="26" align="absmiddle" alt="">&nbsp; Plans the upgrades</h3>
One upgrade per package, checked again against every advisory. In the demo, 4 upgrades clear 124 of 140 findings.
<br><br></td>
</tr>
<tr>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/approve.svg" width="26" align="absmiddle" alt="">&nbsp; Needs a second person</h3>
Nobody can approve a ticket they raised. Each priority sets a deadline, from 7 days for P0 to 180 for P3.
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/verify.svg" width="26" align="absmiddle" alt="">&nbsp; Proves the fix</h3>
A ticket is verified only when a new scan no longer has its findings. The audit log only accepts new entries.
<br><br></td>
<td width="33%" align="center" valign="top"><br>
<h3><img src="docs/readme/icons/explain.svg" width="26" align="absmiddle" alt="">&nbsp; Explains with sources</h3>
Gemini can explain a finding, and every claim cites its evidence. Code, not the model, chooses the fix.
<br><br></td>
</tr>
</table>

<img src="docs/readme/strip-2.svg" width="100%" alt="">

## Screens

| Ranked findings | Why it ranks there |
|:---:|:---:|
| <img src="docs/readme/shot-findings.webp" alt="Critical findings sorted by risk, with Log4Shell at 100. Tags mark the vulnerabilities on the CISA KEV list."> | <img src="docs/readme/shot-score.webp" alt="The score of 90 for Log4Shell broken into severity, exploitation, weight and context, next to the affected package and the recommended upgrade to 2.25.4."> |
| **Upgrade plan** | **AI explanation** |
| <img src="docs/readme/shot-plan.webp" alt="Nine upgrades that clear 140 findings, ordered by the risk each one removes. jackson-databind comes first and clears 60."> | <img src="docs/readme/shot-explain.webp" alt="An AI explanation of Log4Shell that passed the evidence checks. Each claim links to numbered facts and evidence, and the fix is marked as coming from the planner, not AI."> |

## Results

Matching is checked against OSV.dev, the service that `osv-scanner` queries. For search, the options that lost are shown too.

<img src="docs/readme/results.webp" width="100%" alt="Against OSV.dev on 4,000 package versions: precision 1.000 for Maven and PyPI; recall 1.000 for Maven and 0.985 for PyPI. Right advisory in the top 10 of 300 searches within the package: vector 0.933, hybrid 0.917, Postgres full text 0.857; across every advisory: 0.837, 0.777 and 0.233. 0 of 6 prompt injections reached a report. 97 of 98 AI claims were backed by their evidence. The model to forecast exploited CVEs did not reliably beat EPSS and is not shipped.">

<details>
<summary><b>All the numbers</b></summary>

<br>

| What | Result |
|---|---|
| Matcher against OSV.dev | 4,000 queries aimed at range edges, 7,444 expected matches: precision **1.000**; recall **1.000** for Maven and **0.985** for PyPI, leaving out 6 matches whose advisory changed after our snapshot. The 60 real misses are old PyPI versions that don't follow PEP 440. npm and Go were not part of this test. |
| Search, 78,117 text chunks | Right advisory in the top 10 within the package: vector **0.933**, hybrid 0.917, Postgres full text 0.857. Across every advisory: **0.837**, 0.777 and 0.233. Postgres full-text ranking has no IDF, so it isn't BM25. |
| Prompt injection | 6 injections, each fed to a model that obeys them: **0** reached a report (runs in CI). Against live Gemini: 0 of 6 leaked, 5 of them tested on live answers. A plausible false claim that cites real evidence can still pass. |
| Live Gemini, `gemini-3.5-flash` | On 29 November 2026, all 10 fresh answers passed the checks on the first attempt. Gemini served 18 of 20 findings, 8 from cache; 2 of 12 live calls timed out at 60 s and showed the template report. |
| AI claims | **97 of 98** supported and 1 partly. Other AI models did the labelling and a person spot-checked a sample, so read it as an upper bound. |
| Exploit forecast (experiment) | Tested on past dates without leakage. No model reliably beat EPSS: the 95% interval for logistic regression's lead includes zero. **Not shipped**; see the [model card](docs/model_card.md). |
| Scan of this project | 116 dependencies. It found `pip 24.0` (6 advisories) and a bug in our own npm matching. Both are fixed, and the scan now reports 0. |

Methods, error analysis and the commands to repeat each test are in the [evaluation report](docs/evaluation.md).

</details>

<img src="docs/readme/strip-3.svg" width="100%" alt="">

## How it works

Plain code decides what matches, what ranks first and which version fixes it, so the same inputs always give the same answer. The LLM only explains.

```mermaid
flowchart LR
  A["Your SBOM<br/>CycloneDX, SPDX, CSV"] --> B["Matcher<br/>exact version ranges"]
  O["OSV<br/>advisories"] --> B
  B --> C["Scorer<br/>versioned policy"] --> D["Upgrade planner<br/>re-checks each target"] --> T["Tickets"]
  F["CISA KEV, EPSS, NVD"] --> C
  T --> P{"A second person<br/>approves"} --> V["A new scan<br/>proves the fix"]
  C --> E["Evidence pack"] --> G["Gemini<br/>JSON only, no tools"] --> K["Checker<br/>rejects unsupported answers"]
  classDef key fill:#04d175,stroke:#04d175,color:#02140b
  class P,V,K key
```

| Layer | Built with | Role |
|---|---|---|
| **Engine** | <img src="https://cdn.simpleicons.org/python/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;Python | Version matching, scoring policy, upgrade planner, command line |
| **Service** | <img src="https://cdn.simpleicons.org/fastapi/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;FastAPI | API, ticket workflow and roles |
| **Data** | <img src="https://cdn.simpleicons.org/postgresql/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;Postgres | Findings, the search index (pgvector) and an append-only audit log enforced by triggers |
| **Search** | <img src="https://cdn.simpleicons.org/onnx/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;ONNX | Local `all-MiniLM-L6-v2` embeddings of 21,439 advisories |
| **Web** | <img src="https://cdn.simpleicons.org/nextdotjs/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;Next.js<br><img src="https://cdn.simpleicons.org/typescript/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;TypeScript | Dark and light web app |
| **Optional LLM** | <img src="https://cdn.simpleicons.org/googlegemini/0a9f5c" width="20" align="absmiddle" alt="">&nbsp;Gemini | Explains one finding from fixed evidence. If the answer fails the checks, a template report is shown |

## Run it

You need Python 3.12. No database, Docker or API key. This downloads the public feeds, scans a demo app and prints its upgrade plan:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\watch-dawgs ingest kev
.venv\Scripts\watch-dawgs ingest epss
.venv\Scripts\watch-dawgs ingest osv PyPI Maven
.venv\Scripts\watch-dawgs scan samples/demo-sbom-live.cdx.json --exposure internet --criticality 0.9
```

To scan your own app, pass its SBOM. For npm or Go packages, run `ingest osv npm` (about 230 MB) or `ingest osv Go` first.

The numbers on this page come from the feeds of 28 November 2026. New advisories change them: the demo app had 140 findings then, and 152 on 22 December.

<details>
<summary><b>Run the web app</b></summary>

<br>

You also need Docker Desktop and Node.js 24. Run the feed downloads above first.

1. Copy `.env.example` to `.env`. Git ignores it, and variables set in your shell take priority.
2. Start Postgres, create the tables and add two users:

   ```powershell
   docker compose up -d db
   .venv\Scripts\alembic upgrade head
   .venv\Scripts\watch-dawgs users add analyst1 analyst
   .venv\Scripts\watch-dawgs users add approver1 approver
   ```

3. Build the search index. It takes about 30 minutes on a laptop CPU, or 150 seconds on the GPU we tested.

   ```powershell
   .venv\Scripts\watch-dawgs index build --ecosystems PyPI Maven
   ```

4. Start the API. Its docs are at http://127.0.0.1:8000/docs.

   ```powershell
   .venv\Scripts\uvicorn watch_dawgs.api:app --host 127.0.0.1 --port 8000
   ```

5. In a second terminal, start the web app and open http://localhost:3000.

   ```powershell
   npm --prefix apps/web install
   npm --prefix apps/web run dev
   ```

The user picker (`X-Actor` header) is a demo identity, not a login. Keep the API on 127.0.0.1.

</details>

<details>
<summary><b>Try the whole workflow in the web app</b></summary>

<br>

1. **Upload:** choose `analyst1` under "Working as". Upload `samples/demo-sbom-live.cdx.json` as Internet-facing with criticality `0.90`.
2. **Findings:** filter to P0 and open Log4Shell (`CVE-2021-44228`). The page shows each input of its score.
3. **Explain with AI:** check the cited facts (F) and evidence (E). Without a Gemini key you get the template report and the reason.
4. **Upgrade plan:** `log4j-core 2.14.1 → 2.25.4` clears 8 findings. Create a ticket from that row.
5. **Tickets:** move it to Triaged, then Proposed. Approval is locked for `analyst1`, so switch to `approver1`, approve it and move it to In progress, then Fixed.
6. **Verified** is refused, because the latest scan still has the findings. Upload `samples/demo-sbom-live-fixed.cdx.json` and try again: it goes through.
7. **Audit log:** every step is there.

</details>

<details>
<summary><b>Turn on Gemini</b></summary>

<br>

Put `GEMINI_API_KEY` in `.env`. The default model is `gemini-3.5-flash`; change it with `GEMINI_MODEL`.

- `GEMINI_FALLBACK_MODEL`, for example `gemini-3.5-flash-lite`, is tried once when the main model fails. It uses the same key, because free-tier quotas are counted per model.
- If both fail, you get the template report and Google's reason.
- Prompts hold only public advisory text and facts written by code, never your SBOM or your app and team names. On the free tier, Google may use them.

</details>

<details>
<summary><b>Build the search index on an NVIDIA GPU</b></summary>

<br>

On an RTX 3050 Laptop GPU, embedding ran at 679 chunks a second against 50 on the CPU, with the same vectors (cosine ≥ 0.999999).

```powershell
.venv\Scripts\pip uninstall -y onnxruntime
.venv\Scripts\pip install "onnxruntime-gpu[cuda,cudnn]==1.32.0"
```

- The second command also downloads the CUDA 13 and cuDNN 9 runtime, about 1.5 GB.
- `index build` prints the device it used and falls back to the CPU without CUDA. Searches always run on the CPU.
- A later `pip install -e .` brings the CPU `onnxruntime` back. If it does, run `pip uninstall -y onnxruntime onnxruntime-gpu`, then the two commands again.

</details>

<details>
<summary><b>Tests, evaluations and CVSS scores from NVD</b></summary>

<br>

```powershell
.venv\Scripts\python -m pytest
npm --prefix apps/web run e2e
```

- The API tests need `TEST_DATABASE_URL`, set to a database whose name ends in `_test`. Without it they are skipped.
- The browser tests need the running web app, the user `analyst1` and your installed Chrome.
- The evaluations are `watch-dawgs eval matcher | sensitivity | retrieval | agent | claims | ml`. `ml` needs `pip install -e .[ml]`.
- `watch-dawgs ingest nvd <sbom>` adds CVSS scores from NVD. It is optional and rate limited. Without it, CVSS comes from OSV vectors and GitHub's severity labels.

</details>

<img src="docs/readme/strip-4.svg" width="100%" alt="">

## Docs

| Read | For |
|---|---|
| [Evaluation](docs/evaluation.md) | How each result was measured, what went wrong and how to repeat it |
| [Architecture](docs/architecture.md) | Components, data model, design decisions and failure modes |
| [Threat model](docs/threat_model.md) | What an attacker could try, and the control and test for each |
| [Model card](docs/model_card.md) | The exploit forecast that didn't ship, and why |
| [Data dictionary](docs/data_dictionary.md) | Every feed and field, and the terms of each source |
| [Real SBOM samples](samples/real_test_samples/README.md) | Ten SBOMs from real repositories, and what each scan found |
| [Project plan](first_master_WatchDawgs_plan.md) | The full design and the status of each stage |

<details>
<summary><b>Repository map</b></summary>

<br>

| Path | Purpose |
|---|---|
| `src/watch_dawgs/feeds.py`, `sbom.py` | Feed snapshots with hashes; CycloneDX, SPDX and CSV parsing |
| `src/watch_dawgs/osv.py`, `versions.py` | Range matching, alias grouping and version comparison |
| `src/watch_dawgs/scoring.py`, `cvss.py`, `policies/` | The scoring policy and its versioned weights |
| `src/watch_dawgs/planner.py`, `scan.py` | Upgrade planner; the scan pipeline |
| `src/watch_dawgs/workflow.py`, `db.py`, `migrations/` | Tickets, deadlines, approvals and the audit log |
| `src/watch_dawgs/retrieval.py` | Advisory search |
| `src/watch_dawgs/investigate.py`, `llm.py` | Evidence pack, answer checker and Gemini client |
| `src/watch_dawgs/api.py`, `cli.py`, `apps/web/` | API, command line and web app |
| `src/watch_dawgs/evaluate.py`, `ml.py` | Evaluations and the forecast experiment |
| `samples/`, `tests/` | Demo and real SBOMs; tests |
| `docs/readme/` | This page's images and the script that builds them |

</details>

## Limits

- It covers PyPI, npm, Maven and Go. Vendor products, which make up most of CISA's list, are not matched.
- The score weights are a documented judgment, not a trained model. Moving the balance between severity and exploitation by 0.1 puts 19 to 25% of the demo findings in another priority.
- The checker confirms where a claim's sources, versions and identifiers come from. It can't confirm that the claim is true.
- The demo apps, teams and exposure settings are made up, and there is no real login.

<br>

<img src="docs/readme/strip-9.svg" width="100%" alt="">

<div align="center">
<sub>The strips on this page are data: the 140 findings of the demo scan, highest risk on the left. Going down the page, the upgrade plan is applied and cleared findings turn green: after 0, 1, 2, 3, 4 and all 9 upgrades.<br>Data: <a href="https://osv.dev">OSV</a>, <a href="https://www.first.org/epss">FIRST EPSS</a>, <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a> and <a href="https://nvd.nist.gov">NVD</a>, each under its own terms (see <a href="NOTICE">NOTICE</a>). This product uses the NVD API but is not endorsed or certified by the NVD.<br>Code: <a href="LICENSE">Apache License 2.0</a>.</sub>
</div>
