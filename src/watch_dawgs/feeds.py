"""Downloads the public feeds. Each download is saved as a snapshot named by its content hash, and logged in a
JSONL manifest. Everything that reads feed data uses the latest snapshot."""

import csv
import gzip
import hashlib
import itertools
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path

# Verify at build time: endpoints, hosting and rate limits change.
URLS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "osv": "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
}
OSV_ECOSYSTEMS = ("PyPI", "npm", "Maven", "Go")
_UA = {"User-Agent": "watch-dawgs/0.1"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class FeedError(RuntimeError):
    """A feed could not be fetched, validated or found locally."""


def data_dir() -> Path:
    return Path(os.environ.get("WATCH_DAWGS_DATA", "data"))


def _manifest() -> Path:
    return data_dir() / "ingest_runs.jsonl"


def open_url(url: str, headers: dict, timeout: int, data: bytes | None = None):
    # Feed URLs are module constants; file: exists only so tests can serve fixtures.
    if urllib.parse.urlsplit(url).scheme not in ("https", "file"):
        raise ValueError(f"refusing non-https feed URL: {url}")
    req = urllib.request.Request(url, data=data, headers={**_UA, **headers})  # noqa: S310 - scheme checked above
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310


def _record(run: dict) -> dict:
    run = {"fetched_at": datetime.now(UTC).isoformat(timespec="seconds"), **run}
    m = _manifest()
    m.parent.mkdir(parents=True, exist_ok=True)
    with m.open("a", encoding="utf-8") as f:
        f.write(json.dumps(run) + "\n")
    return run


def _snapshot(source: str, url: str, ext: str, validate) -> dict:
    """Download url, validate it, store it content-addressed. Same hash as before = 'unchanged'."""
    dest = data_dir() / "raw" / source.replace(":", "_")
    dest.mkdir(parents=True, exist_ok=True)
    tmp = dest / ".partial"
    sha, size = hashlib.sha256(), 0
    try:
        with open_url(url, {}, 300) as r, tmp.open("wb") as f:
            while chunk := r.read(1 << 20):
                sha.update(chunk)
                f.write(chunk)
                size += len(chunk)
        meta = validate(tmp)
    except (urllib.error.URLError, OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        tmp.unlink(missing_ok=True)
        _record({"source": source, "url": url, "status": "failed", "error": str(e)})
        raise FeedError(f"{source}: fetch or validation failed: {e}") from e
    digest = sha.hexdigest()
    path = dest / f"{digest[:16]}{ext}"
    status = "unchanged" if path.exists() else "new"
    if status == "new":
        tmp.replace(path)
    else:
        tmp.unlink()
    rel = path.relative_to(data_dir()).as_posix()
    return _record(
        {"source": source, "url": url, "status": status, "sha256": digest, "bytes": size, "path": rel, **meta}
    )


def current(source: str) -> dict:
    m = _manifest()
    if m.exists():
        for line in reversed(m.read_text(encoding="utf-8").splitlines()):
            run = json.loads(line)
            if run.get("source") == source and run.get("path"):
                return run
    raise FeedError(f"no {source} snapshot; run `watch-dawgs ingest {source.replace(':', ' ')}` first")


def current_path(source: str) -> Path:
    return data_dir() / current(source)["path"]


# --- KEV ---


def _validate_kev(path: Path) -> dict:
    vulns = json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"]
    if not vulns or not all(_CVE.match(v["cveID"]) for v in vulns):
        raise ValueError("KEV feed has no entries or a malformed cveID")
    return {"records": len(vulns)}


def ingest_kev() -> dict:
    return _snapshot("kev", URLS["kev"], ".json", _validate_kev)


def load_kev() -> dict[str, dict]:
    data = json.loads(current_path("kev").read_text(encoding="utf-8"))
    return {v["cveID"]: v for v in data["vulnerabilities"]}


# --- EPSS ---


def _read_epss(path: Path) -> tuple[dict[str, float], dict]:
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        first = f.readline()
        meta = {}
        if first.startswith("#"):
            meta = dict(kv.split(":", 1) for kv in first[1:].strip().split(",") if ":" in kv)
            rows = csv.DictReader(f)
        else:
            rows = csv.DictReader(itertools.chain([first], f))
        scores = {r["cve"]: float(r["epss"]) for r in rows}
    return scores, meta


def _validate_epss(path: Path) -> dict:
    scores, meta = _read_epss(path)
    if not scores or not all(0 <= s <= 1 for s in scores.values()):
        raise ValueError("EPSS file empty or has scores outside [0, 1]")
    return {"records": len(scores), "score_date": meta.get("score_date"), "model_version": meta.get("model_version")}


def ingest_epss() -> dict:
    return _snapshot("epss", URLS["epss"], ".csv.gz", _validate_epss)


def load_epss() -> tuple[dict[str, float], dict]:
    return _read_epss(current_path("epss"))


# --- OSV ---


def _validate_osv(path: Path) -> dict:
    with zipfile.ZipFile(path) as zf:
        n = sum(1 for name in zf.namelist() if name.endswith(".json"))
    if not n:
        raise ValueError("OSV dump contains no records")
    return {"records": n}


def ingest_osv(ecosystem: str) -> dict:
    if ecosystem not in OSV_ECOSYSTEMS:
        raise FeedError(f"unsupported OSV ecosystem {ecosystem!r}; choose from {OSV_ECOSYSTEMS}")
    return _snapshot(f"osv:{ecosystem}", URLS["osv"].format(eco=ecosystem), ".zip", _validate_osv)


# --- NVD (per-CVE cache, rate limited) ---


def _nvd_dir() -> Path:
    return data_dir() / "raw" / "nvd"


def ingest_nvd(cves, api_key: str | None = None, sleep=time.sleep) -> dict:
    # shortcut: per-CVE cache files are not content-addressed; use an nvd_cves table if NVD runs at scale.
    d = _nvd_dir()
    d.mkdir(parents=True, exist_ok=True)
    todo = [c for c in sorted(set(cves)) if _CVE.match(c) and not (d / f"{c}.json").exists()]
    delay = 0.6 if api_key else 6.0  # NVD guidance: ~5 requests / 30 s without a key, ~50 with
    headers = {**_UA, **({"apiKey": api_key} if api_key else {})}
    fetched, missing = 0, []
    for i, cve in enumerate(todo):
        if i:
            sleep(delay)
        url = URLS["nvd"].format(cve=cve)
        try:
            with open_url(url, headers, 60) as r:
                body = r.read()
            json.loads(body)  # validate before caching
        except urllib.error.HTTPError as e:
            if e.code == 404:
                missing.append(cve)
                continue
            _record({"source": "nvd", "status": "failed", "error": f"{cve}: HTTP {e.code}", "fetched": fetched})
            raise FeedError(f"nvd: HTTP {e.code} for {cve} (rate limited? set NVD_API_KEY)") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            _record({"source": "nvd", "status": "failed", "error": f"{cve}: {e}", "fetched": fetched})
            raise FeedError(f"nvd: fetch failed for {cve}: {e}") from e
        (d / f"{cve}.json").write_bytes(body)
        fetched += 1
    return _record(
        {
            "source": "nvd",
            "status": "new" if fetched else "unchanged",
            "requested": len(todo),
            "fetched": fetched,
            "missing": missing,
        }
    )


def nvd_score(cve: str) -> float | None:
    """Cached NVD base score: CVSS v3.1, then v3.0, then v4.0; the NVD 'Primary' entry first."""
    p = _nvd_dir() / f"{cve}.json"
    if not _CVE.match(cve) or not p.exists():
        return None
    vulns = json.loads(p.read_text(encoding="utf-8")).get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(k) or []
        if entries:
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            return float(entry["cvssData"]["baseScore"])
    return None
