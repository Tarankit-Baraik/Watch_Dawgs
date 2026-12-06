import gzip
import json
import shutil
import zipfile
from datetime import date
from pathlib import Path

import pytest

from watch_dawgs import feeds
from watch_dawgs.osv import OsvIndex, match


@pytest.fixture(autouse=True)
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("WATCH_DAWGS_DATA", str(tmp_path / "data"))
    return tmp_path


def _kev(path, cves):
    path.write_text(json.dumps({"vulnerabilities": [{"cveID": c, "dateAdded": "2021-12-10"} for c in cves]}))
    return path.as_uri()


def test_snapshot_is_content_addressed_and_idempotent(data, monkeypatch):
    monkeypatch.setitem(feeds.URLS, "kev", _kev(data / "kev.json", ["CVE-2021-44228"]))
    first, second = feeds.ingest_kev(), feeds.ingest_kev()
    assert (first["status"], second["status"]) == ("new", "unchanged")
    assert first["sha256"] == second["sha256"] and first["records"] == 1
    assert "CVE-2021-44228" in feeds.load_kev()

    _kev(data / "kev.json", ["CVE-2021-44228", "CVE-2022-22965"])
    third = feeds.ingest_kev()
    assert third["status"] == "new" and len(feeds.load_kev()) == 2
    assert len(list((data / "data" / "raw" / "kev").glob("*.json"))) == 2  # history kept


def test_invalid_feed_rejected_and_recorded(data, monkeypatch):
    (data / "bad.json").write_text(json.dumps({"foo": 1}))
    monkeypatch.setitem(feeds.URLS, "kev", (data / "bad.json").as_uri())
    with pytest.raises(feeds.FeedError):
        feeds.ingest_kev()
    with pytest.raises(feeds.FeedError, match="ingest kev"):
        feeds.current("kev")
    runs = [json.loads(x) for x in (data / "data" / "ingest_runs.jsonl").read_text().splitlines()]
    assert runs[-1]["status"] == "failed"


def test_epss_snapshot_and_reader(data, monkeypatch):
    src = data / "epss.csv.gz"
    with gzip.open(src, "wt") as f:
        f.write(
            "#model_version:v2025.03.14,score_date:2025-03-15T00:00:00+0000\n"
            "cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2020-28493,0.00213,0.6\n"
        )
    monkeypatch.setitem(feeds.URLS, "epss", src.as_uri())
    run = feeds.ingest_epss()
    assert run["score_date"] == "2025-03-15T00:00:00+0000" and run["records"] == 2
    scores, meta = feeds.load_epss()
    assert scores["CVE-2021-44228"] == 0.94358 and meta["model_version"] == "v2025.03.14"


def test_osv_ingest_validates_zip(data, monkeypatch):
    src = data / "all.zip"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("GHSA-1.json", "{}")
    monkeypatch.setitem(feeds.URLS, "osv", src.as_uri())
    assert feeds.ingest_osv("PyPI")["records"] == 1
    with pytest.raises(feeds.FeedError):
        feeds.ingest_osv("RubyGems")


def _nvd_doc(*metrics):
    return {"vulnerabilities": [{"cve": {"id": "x", "metrics": dict(metrics)}}]}


def test_nvd_cache_rate_limit_and_score(data, monkeypatch):
    src = data / "nvd"
    src.mkdir()
    for cve, score in [("CVE-2021-44228", 10.0), ("CVE-2021-45046", 9.0)]:
        doc = _nvd_doc(
            (
                "cvssMetricV31",
                [
                    {"type": "Secondary", "cvssData": {"baseScore": 1.0}},
                    {"type": "Primary", "cvssData": {"baseScore": score}},
                ],
            )
        )
        (src / f"{cve}.json").write_text(json.dumps(doc))
    monkeypatch.setitem(feeds.URLS, "nvd", src.as_uri() + "/{cve}.json")
    sleeps = []
    run = feeds.ingest_nvd(["CVE-2021-45046", "CVE-2021-44228", "../../etc/passwd"], sleep=sleeps.append)
    assert run["fetched"] == 2 and sleeps == [6.0]  # invalid ID never reaches a URL
    assert feeds.ingest_nvd(["CVE-2021-44228"], sleep=sleeps.append)["status"] == "unchanged"
    assert feeds.nvd_score("CVE-2021-44228") == 10.0
    assert feeds.nvd_score("CVE-1999-0001") is None


def test_non_https_feed_url_refused(monkeypatch):
    monkeypatch.setitem(feeds.URLS, "kev", "http://example.invalid/kev.json")
    with pytest.raises(feeds.FeedError, match="non-https"):
        feeds.ingest_kev()


# --- data contracts: small real samples recorded from each feed (tests/fixtures/feeds) ---

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"


def test_kev_contract(monkeypatch):
    monkeypatch.setitem(feeds.URLS, "kev", (FIXTURES / "kev.json").as_uri())
    assert feeds.ingest_kev()["records"] == 2
    entry = feeds.load_kev()["CVE-2021-44228"]
    date.fromisoformat(entry["dateAdded"])  # scan.py and ml.py read this as an ISO date
    assert entry["knownRansomwareCampaignUse"] in {"Known", "Unknown"}  # scan.py's ransomware flag


def test_epss_contract(monkeypatch):
    monkeypatch.setitem(feeds.URLS, "epss", (FIXTURES / "epss.csv.gz").as_uri())
    run = feeds.ingest_epss()
    assert run["records"] == 2 and run["score_date"] and run["model_version"]
    scores, _ = feeds.load_epss()
    assert 0 <= scores["CVE-2022-22965"] <= 1
    with gzip.open(FIXTURES / "epss.csv.gz", "rt") as f:
        f.readline()
        assert f.readline().strip().split(",") == ["cve", "epss", "percentile"]  # ml.py indexes these columns


def test_osv_contract(monkeypatch):
    monkeypatch.setitem(feeds.URLS, "osv", (FIXTURES / "osv.zip").as_uri())
    assert feeds.ingest_osv("PyPI")["records"] == 3
    index = OsvIndex.from_zips([FIXTURES / "osv.zip"])
    assert not index.quarantined
    groups, unevaluated = match(index, "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert unevaluated == 0 and [g.fixed for g in groups] == ["2.15.0"] and "CVE-2021-44228" in groups[0].cves
    groups, _ = match(index, "PyPI", "PyYAML", "5.3")
    assert len(groups) == 1 and groups[0].fixed == "5.3.1"  # GHSA and PYSEC aliases merge into one finding
    assert set(groups[0].ids) >= {"GHSA-6757-jp84-gxfx", "PYSEC-2020-96", "CVE-2020-1747"}


def test_nvd_contract(data):
    cache = data / "data" / "raw" / "nvd"
    cache.mkdir(parents=True)
    shutil.copy(FIXTURES / "nvd-CVE-2022-22965.json", cache / "CVE-2022-22965.json")
    assert feeds.nvd_score("CVE-2022-22965") == 9.8
