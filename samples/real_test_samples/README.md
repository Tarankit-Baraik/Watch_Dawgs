# Real SBOM samples

Ten SBOMs of public repositories, generated on 7 Dec 2026 with Syft 1.57.2 (`syft scan dir:<clone>`) or exported from GitHub's dependency graph (`gh api repos/<owner>/<repo>/dependency-graph/sbom`). They test parsing on real generator output; `tests/test_real_samples.py` pins each file's component and skip counts.

| File | Repository | Version scanned | Generator, format | Components | Findings (P0/P1/P2/P3) | KEV |
|---|---|---|---|---|---|---|
| `syft-OWASP_NodeGoat@master.cdx.json` | OWASP/NodeGoat | `master` c5cb68a | Syft, CycloneDX | 381 npm | 90 (0/0/2/88) | 0 |
| `syft-WebGoat_WebGoat@v8.0.0.cdx.json` | WebGoat/WebGoat | `v8.0.0` 985148e | Syft, CycloneDX | 67 Maven | 62 (2/5/9/46) | 2 |
| `syft-anxolerd_dvpwa@master.cdx.json` | anxolerd/dvpwa | `master` 4a8f4a4 | Syft, CycloneDX | 20 PyPI | 0 | 0 |
| `syft-we45_Vulnerable-Flask-App@master.spdx.json` | we45/Vulnerable-Flask-App | `master` b6a4f97 | Syft, SPDX 2.3 | 28 PyPI | 89 (0/0/1/88) | 0 |
| `syft-gin-gonic_gin@v1.6.0.spdx.json` | gin-gonic/gin | `v1.6.0` c4fd248 | Syft, SPDX 2.3 | 8 Go | 0 | 0 |
| `syft-spring-projects_spring-petclinic@1.5.x.spdx.json` | spring-projects/spring-petclinic | `1.5.x` c36452a | Syft, SPDX 2.3 | 17 Maven | 18 (1/0/0/17) | 1 |
| `github-snyk-labs_nodejs-goof.spdx.json` | snyk-labs/nodejs-goof | default branch | GitHub, SPDX 2.3 | 980 npm | 315 (1/2/12/300) | 1 |
| `github-snyk-labs_java-goof.spdx.json` | snyk-labs/java-goof | default branch | GitHub, SPDX 2.3 | 33 Maven | 115 (5/9/15/86) | 5 |
| `github-appsecco_dvna.spdx.json` | appsecco/dvna | default branch | GitHub, SPDX 2.3 | 19 npm | 4 (0/1/0/3), 58 unevaluated ranges | 0 |
| `github-Tarankit-Baraik_Watch_Dawgs.spdx.json` | this repository | default branch | GitHub, SPDX 2.3 | 60 npm | 0 | 0 |

Findings are from the local feed snapshots of 27 Nov 2026 (OSV PyPI, Maven and npm; KEV; EPSS) and the OSV Go snapshot of 9 Dec 2026; `out/eval/real_samples.json` holds the full result for the non-Go files.

What the real files show:
- **Range versions.** GitHub's export of a repository without a lockfile carries manifest ranges such as `^0.4.0` (dvna). Watch_Dawgs reports those as unevaluated ranges instead of guessing a version.
- **No version.** GitHub leaves `versionInfo` empty for unpinned Python and Maven dependencies (this repository, java-goof); they are skipped as `no_version`.
- **No purl.** Syft lists files and some Maven modules without a package URL (WebGoat: 27); they are skipped as `no_purl`.
- **Clean control.** dvpwa pins current versions, so 0 findings is the expected result.
- **Go** needs `watch-dawgs ingest osv Go` before a scan; without it the scan stops with that instruction. gin's 0 is correct: Syft lists its dependencies, not gin itself, and the only advisories for them (six for `gopkg.in/yaml.v2`) are fixed at or before the pinned 2.2.8.

The SBOMs list package names and versions only; no source code from these repositories is included.
