from conftest import index, rec
from watch_dawgs.sbom import Component
from watch_dawgs.scan import run_scan
from watch_dawgs.scoring import load_policy

LOG4J = "org.apache.logging.log4j:log4j-core"
POLICY = load_policy()


def _fixture():
    idx = index(
        rec(
            "GHSA-jfh8-c2jp-5v3q",
            LOG4J,
            [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}],
            eco="Maven",
            aliases=["CVE-2021-44228"],
        ),
        rec(
            "GHSA-7rjr-3q55-vv33",
            LOG4J,
            [{"introduced": "2.0-beta9"}, {"fixed": "2.16.0"}],
            eco="Maven",
            aliases=["CVE-2021-45046"],
        ),
        # does not affect 2.14.1 but does affect the first candidate target 2.16.0
        rec(
            "GHSA-p6xc-xr62-6r2g",
            LOG4J,
            [{"introduced": "2.16.0"}, {"fixed": "2.17.0"}],
            eco="Maven",
            aliases=["CVE-2021-45105"],
        ),
        rec(
            "GHSA-only-1",
            "tinylib",
            [{"introduced": "0"}, {"fixed": "2.0"}],
            database_specific={"severity": "MODERATE"},
        ),
        rec("GHSA-nofix-1", "tinylib", [{"introduced": "0"}, {"last_affected": "1.9"}], aliases=["CVE-2023-0009"]),
    )
    comps = [
        Component("shop", "Maven", LOG4J, "2.14.1", "pkg:maven/x/y@2.14.1", "runtime", "core", 1.0, "internet"),
        Component("shop", "PyPI", "tinylib", "1.9", "pkg:pypi/tinylib@1.9", "dev", "core", None, None),
    ]
    kev = {
        "CVE-2021-44228": {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}
    }
    epss = {"CVE-2021-44228": 0.944, "CVE-2021-45046": 0.9}
    nvd = {"CVE-2021-44228": 10.0, "CVE-2021-45046": 9.0}.get
    return run_scan(comps, idx, kev, epss, POLICY, nvd_score=nvd)


def test_findings_ranked_and_explained():
    r = _fixture()
    top = r["findings"][0]
    assert top["vuln_group"] == "CVE-2021-44228" and top["score"]["band"] == "P0" and top["score"]["override"]
    assert top["kev"] == {"date_added": "2021-12-10", "ransomware": True}
    assert top["score"]["inputs"]["cvss_source"] == "nvd"
    # 100.0, 93.16 (P0); then dev-scope tinylib: label CVSS 5.5 -> 11.94, default CVSS 5.0 -> 11.42 (P3)
    assert [f["vuln_group"] for f in r["findings"]] == [
        "CVE-2021-44228",
        "CVE-2021-45046",
        "GHSA-only-1",
        "CVE-2023-0009",
    ]
    assert [f["score"]["risk"] for f in r["findings"]] == [100.0, 93.16, 11.94, 11.42]

    ghsa_only = next(f for f in r["findings"] if f["vuln_group"] == "GHSA-only-1")
    assert ghsa_only["score"]["inputs"]["cvss_source"] == "ghsa_label"
    assert any("no CVE alias" in a for a in ghsa_only["score"]["assumptions"])
    assert ghsa_only["score"]["inputs"]["scope"] == "dev"
    assert r["stats"]["by_band"]["P0"] == 2 and r["stats"]["unevaluated_ranges"] == 0


def test_plan_reverifies_target_and_ranks_by_risk_removed():
    plans = {p["package"]: p for p in _fixture()["plans"]}
    log4j = plans[LOG4J]
    assert log4j["target"] == "2.17.0"  # 2.16.0 bumped: still hit by CVE-2021-45105
    assert log4j["status"] == "clean" and log4j["major_jump"] is False
    assert sorted(log4j["clears"]) == ["CVE-2021-44228", "CVE-2021-45046"]

    tiny = plans["tinylib"]
    assert tiny["target"] == "2.0" and tiny["major_jump"] is True
    assert sorted(tiny["clears"]) == ["CVE-2023-0009", "GHSA-only-1"]  # 2.0 > last_affected 1.9, so both clear
    assert list(plans)[0] == LOG4J
