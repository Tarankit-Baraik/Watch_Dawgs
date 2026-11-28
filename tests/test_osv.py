import json
import zipfile

from conftest import index, rec
from watch_dawgs.osv import OsvIndex, match, normalize_name, severity_inputs

LOG4J = "org.apache.logging.log4j:log4j-core"


def keys(groups):
    return [g.key for g in groups]


def test_introduced_zero_until_fixed():
    idx = index(rec("PYSEC-1", "Django", [{"introduced": "0"}, {"fixed": "3.2.4"}]))
    (g,), n = match(idx, "PyPI", "django", "3.2")
    assert g.key == "PYSEC-1" and g.fixed == "3.2.4" and n == 0
    assert match(idx, "PyPI", "django", "3.2.4")[0] == []
    assert match(idx, "PyPI", "django", "3.2.4.dev0")[0]  # dev release precedes 3.2.4


def test_multiple_intervals_report_the_closing_fix():
    events = [{"fixed": "2.3"}, {"introduced": "2.0"}, {"introduced": "1.0"}, {"fixed": "1.2"}]  # unsorted on purpose
    idx = index(rec("X-1", "pkg", events))
    assert match(idx, "PyPI", "pkg", "0.9")[0] == []
    assert match(idx, "PyPI", "pkg", "1.1")[0][0].fixed == "1.2"
    assert match(idx, "PyPI", "pkg", "1.5")[0] == []
    assert match(idx, "PyPI", "pkg", "2.1")[0][0].fixed == "2.3"
    assert match(idx, "PyPI", "pkg", "2.3")[0] == []


def test_last_affected_means_no_known_fix():
    idx = index(rec("X-2", "pkg", [{"introduced": "0"}, {"last_affected": "1.4"}]))
    (g,), _ = match(idx, "PyPI", "pkg", "1.4")
    assert g.fixed is None and g.hits[0].last_affected == "1.4"
    assert match(idx, "PyPI", "pkg", "1.4.1")[0] == []


def test_limit_bounds_the_range():
    idx = index(rec("X-3", "pkg", [{"introduced": "0"}, {"limit": "2.0"}]))
    assert match(idx, "PyPI", "pkg", "1.9")[0]
    assert match(idx, "PyPI", "pkg", "2.0")[0] == []


def test_versions_list_match_with_git_only_ranges():
    r = {
        "id": "PYSEC-4",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pkg"},
                "versions": ["1.0", "1.1"],
                "ranges": [{"type": "GIT", "repo": "https://x", "events": [{"introduced": "abc"}]}],
            }
        ],
    }
    (g,), _ = match(index(r), "PyPI", "pkg", "1.1")
    assert g.match_type == "versions_list" and g.fixed is None
    assert match(index(r), "PyPI", "pkg", "1.2")[0] == []


def test_withdrawn_records_ignored():
    idx = index(rec("X-5", "pkg", [{"introduced": "0"}], withdrawn="2024-01-01T00:00:00Z"))
    assert match(idx, "PyPI", "pkg", "1.0")[0] == []


def test_alias_graph_merges_pysec_and_ghsa_into_one_group():
    a = rec("PYSEC-2021-66", "Jinja2", [{"introduced": "0"}, {"fixed": "2.11.3"}], aliases=["CVE-2020-28493"])
    b = rec("GHSA-g3rq-g295-4j3m", "jinja2", [{"introduced": "0"}, {"fixed": "2.11.3"}], aliases=["CVE-2020-28493"])
    (g,), _ = match(index(a, b), "PyPI", "jinja2", "2.10")
    assert g.key == "CVE-2020-28493" and g.cves == ("CVE-2020-28493",)
    assert set(g.record_ids) == {"PYSEC-2021-66", "GHSA-g3rq-g295-4j3m"}


def test_alias_chain_is_transitive_and_distinct_vulns_stay_apart():
    a = rec("PYSEC-A", "pkg", [{"introduced": "0"}, {"fixed": "2.0"}], aliases=["GHSA-B"])
    b = rec("GHSA-B", "pkg", [{"introduced": "0"}, {"fixed": "2.1"}], aliases=["CVE-2022-0001"])
    c = rec("GHSA-C", "pkg", [{"introduced": "0"}, {"fixed": "1.5"}], aliases=["CVE-2022-0002"])
    groups, _ = match(index(a, b, c), "PyPI", "pkg", "1.0")
    assert keys(groups) == ["CVE-2022-0001", "CVE-2022-0002"]
    assert groups[0].fixed == "2.1"  # conservative: highest fix across the group's advisories


def test_unparseable_version_is_counted_not_matched():
    idx = index(rec("X-6", "pkg", [{"introduced": "0"}, {"fixed": "2.0"}]))
    groups, unevaluated = match(idx, "PyPI", "pkg", "not a version!!")
    assert groups == [] and unevaluated == 1


def test_npm_semver_and_maven_ecosystem_ranges():
    npm = rec("GHSA-npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}], eco="npm", rtype="SEMVER")
    assert match(index(npm), "npm", "lodash", "4.17.15")[0][0].fixed == "4.17.21"
    mvn = rec("GHSA-jfh8-c2jp-5v3q", LOG4J, [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}], eco="Maven")
    assert match(index(mvn), "Maven", LOG4J, "2.14.1")[0]
    assert match(index(mvn), "Maven", LOG4J, "2.0-alpha1")[0] == []
    assert match(index(mvn), "Maven", LOG4J, "2.15.0")[0] == []


def test_pep503_name_normalization():
    assert normalize_name("PyPI", "PyYAML") == normalize_name("PyPI", "pyyaml") == "pyyaml"
    assert normalize_name("PyPI", "Zope.Interface") == normalize_name("PyPI", "zope_interface")
    assert normalize_name("npm", "Foo") == "Foo"


def test_severity_inputs():
    r = rec(
        "GHSA-x",
        "pkg",
        [{"introduced": "0"}],
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}, {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}],
        database_specific={"severity": "HIGH"},
    )
    (g,), _ = match(index(r), "PyPI", "pkg", "1.0")
    assert severity_inputs(g) == (["CVSS:3.1/AV:N"], ["HIGH"])


def test_from_zips_filters_and_quarantines(tmp_path):
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("good.json", json.dumps(rec("GHSA-1", "pkg", [{"introduced": "0"}])))
        zf.writestr("other.json", json.dumps(rec("GHSA-2", "unwanted", [{"introduced": "0"}])))
        zf.writestr("bad.json", "{not json")
        zf.writestr("noid.json", "{}")
    idx = OsvIndex.from_zips([path], wanted={("PyPI", "pkg")})
    assert [r["id"] for r in idx.records("PyPI", "pkg")] == ["GHSA-1"]
    assert idx.records("PyPI", "unwanted") == []
    assert len(idx.quarantined) == 2


def test_range_versions_lists_every_bound_for_the_package():
    from watch_dawgs.osv import range_versions

    r = rec(
        "GHSA-36p3-wjmg-h94x",
        "org.springframework:spring-beans",
        [{"introduced": "0"}, {"fixed": "5.2.20"}, {"introduced": "5.3.0"}, {"fixed": "5.3.18"}],
        eco="Maven",
    )
    r["affected"].append(
        {
            "package": {"ecosystem": "Maven", "name": "other:pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9.9"}]}],
        }
    )
    assert range_versions(r, "Maven", "org.springframework:spring-beans") == ["5.2.20", "5.3.0", "5.3.18"]
