# Data dictionary

Watch_Dawgs downloads four public feeds at run time (`watch-dawgs ingest …`, code in `src/watch_dawgs/feeds.py`). Every download is validated, then saved under `data/raw/<source>/<sha256-prefix>.<ext>` and recorded in `data/ingest_runs.jsonl`. An unchanged download is a no-op, and existing snapshots are never modified. Each scan stores the hashes of the snapshots it used.

Small real samples of each feed live in `tests/fixtures/feeds/`. The data-contract tests in `tests/test_feeds.py` parse them, so a format change at a source fails a test rather than an ingest.

## Sources

| Source | URL | Format | Refresh |
|---|---|---|---|
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON | on demand |
| FIRST EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | gzip CSV, one comment line | on demand (published daily) |
| OSV | `https://osv-vulnerabilities.storage.googleapis.com/{PyPI,npm,Maven,Go}/all.zip` | zip of OSV JSON records | on demand |
| NVD | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}` | JSON per CVE | cached per CVE, rate limited (6 s between calls, 0.6 s with `NVD_API_KEY`) |

## Fields used

### CISA KEV

| Field | Type | Used by | Purpose |
|---|---|---|---|
| `vulnerabilities[].cveID` | `CVE-YYYY-N+` | `feeds`, `scan` | key; validated on ingest |
| `vulnerabilities[].dateAdded` | ISO date | `scan`, `ml` | "on KEV since" on findings; the label in the KEV forecast |
| `vulnerabilities[].knownRansomwareCampaignUse` | `Known` / `Unknown` | `scan` | ransomware flag on findings |

### FIRST EPSS

| Field | Type | Used by | Purpose |
|---|---|---|---|
| comment line `model_version`, `score_date` | text | `feeds` | recorded with the snapshot |
| `cve` | CVE ID | `feeds`, `ml` | key |
| `epss` | float 0–1 | `scoring`, `ml` | exploitation signal (E = √EPSS unless on KEV) |
| `percentile` | float 0–1 | `ml` | forecast feature only |

### OSV

| Field | Used by | Purpose |
|---|---|---|
| `id`, `aliases` | `osv` | identity; aliases merge CVE, GHSA and PYSEC IDs into one finding |
| `affected[].package.ecosystem`, `.name` | `osv` | package lookup (names normalised per ecosystem) |
| `affected[].ranges[].events` (`introduced`, `fixed`, `last_affected`, `limit`) | `osv`, `planner` | affected-range walk and fix versions |
| `affected[].versions` | `osv` | explicit affected-version lists |
| `severity[]` (`CVSS_V3` vector) | `osv`, `cvss` | CVSS fallback when NVD has no score |
| `database_specific.severity` | `osv` | GitHub severity label, the next fallback |
| `database_specific.cwe_ids` | `evaluate` | retrieval evaluation labels |
| `summary`, `details` | `retrieval`, `investigate` | evidence passages; untrusted text, never a source of IDs or versions |
| `withdrawn`, `modified` | `osv`, `evaluate` | withdrawn records never match; oracle drift checks |

Records without a string `id` are quarantined and counted on the scan.

### NVD

| Field | Used by | Purpose |
|---|---|---|
| `vulnerabilities[0].cve.metrics.cvssMetricV31` / `V30` / `V40` | `feeds.nvd_score` | CVSS base score, NVD "Primary" entry first |

## Terms and attribution

Each source keeps its own terms; see `NOTICE`. NVD requires the notice "This product uses the NVD API but is not endorsed or certified by the NVD." OSV records carry the licence of their source database (see https://google.github.io/osv.dev/data/). The fixtures in `tests/fixtures/feeds/` are excerpts kept only for tests: whole records, unchanged, with the KEV `count` set to match.
