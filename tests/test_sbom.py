import json

import pytest

from watch_dawgs.sbom import MAX_BYTES, SbomError, load_components, parse_purl


@pytest.mark.parametrize(
    "purl,expected",
    [
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ),
        ("pkg:npm/%40babel/traverse@7.22.0", ("npm", "@babel/traverse", "7.22.0")),
        ("pkg:npm/@angular/core@16.0.0", ("npm", "@angular/core", "16.0.0")),
        ("pkg:npm/@angular/core", ("npm", "@angular/core", None)),
        ("pkg:pypi/PyYAML@5.3?arch=any#sub/path", ("PyPI", "PyYAML", "5.3")),
        ("pkg:golang/github.com/gin-gonic/gin@v1.6.0", ("Go", "github.com/gin-gonic/gin", "v1.6.0")),
        ("pkg:gem/rails@5.0.0", None),
    ],
)
def test_parse_purl(purl, expected):
    assert parse_purl(purl) == expected


@pytest.mark.parametrize("bad", ["maven/x/y@1", "pkg:maven/onlyname@1", "pkg:pypi/ns/name@1"])
def test_parse_purl_rejects(bad):
    with pytest.raises(SbomError):
        parse_purl(bad)


def _cdx(tmp_path, components, **doc):
    p = tmp_path / "bom.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components, **doc}))
    return p


def test_cyclonedx_nested_scope_dedupe_and_skips(tmp_path):
    p = _cdx(
        tmp_path,
        [
            {
                "purl": "pkg:pypi/django@3.2",
                "scope": "required",
                "components": [{"purl": "pkg:pypi/sqlparse@0.4.1", "scope": "optional"}],
            },
            {"purl": "pkg:pypi/django@3.2"},
            {"name": "no-purl"},
            {"purl": "pkg:gem/rails@5.0.0"},
            {"purl": "pkg:pypi/noversion"},
            {"purl": "pkg:maven/broken@1"},
            "junk",
        ],
        metadata={"component": {"name": "shop-api"}},
    )
    comps, skipped = load_components(p, exposure="internal", criticality=0.9)
    assert [(c.name, c.scope) for c in comps] == [("django", "runtime"), ("sqlparse", "dev")]
    assert comps[0].app == "shop-api" and comps[0].exposure == "internal" and comps[0].criticality == 0.9
    assert skipped == {"no_purl": 1, "unsupported_ecosystem": 1, "no_version": 1, "bad_purl": 1, "malformed": 1}


def test_cyclonedx_rejects_wrong_format_and_oversize(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"bomFormat": "Other", "spdxVersion": "SPDX-3.0"}))
    with pytest.raises(SbomError, match="CycloneDX"):
        load_components(p)
    p.write_bytes(b" " * (MAX_BYTES + 1))
    with pytest.raises(SbomError, match="too large"):
        load_components(p)


def test_asset_context_validated(tmp_path):
    p = _cdx(tmp_path, [])
    with pytest.raises(SbomError):
        load_components(p, criticality=0.1)
    with pytest.raises(SbomError):
        load_components(p, exposure="dmz")


def test_csv_inventory(tmp_path):
    p = tmp_path / "inv.csv"
    p.write_text(
        "app,owner_team,package,version,ecosystem,scope,criticality,exposure\n"
        "billing,payments,org.apache.logging.log4j:log4j-core,2.14.1,maven,runtime,1.0,internet\n"
        "billing,payments,pytest,7.0.0,PyPI,dev,,\n"
    )
    comps, _ = load_components(p, exposure="internal")
    assert comps[0].purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert (comps[1].scope, comps[1].criticality, comps[1].exposure) == ("dev", None, "internal")


@pytest.mark.parametrize(
    "row,msg",
    [
        ("a,t,x,1.0,rubygems,runtime", "ecosystem"),
        ("a,t,x,1.0,pypi,staging", "scope"),
        ("a,t,,1.0,pypi,runtime", "required"),
        ("a,t,log4j-core,1.0,maven,runtime", "group:artifact"),
    ],
)
def test_csv_rejects_bad_rows(tmp_path, row, msg):
    p = tmp_path / "inv.csv"
    p.write_text("app,owner_team,package,version,ecosystem,scope\n" + row + "\n")
    with pytest.raises(SbomError, match=msg):
        load_components(p)


def _purl(locator):
    return [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": locator}]


def test_spdx_json(tmp_path):
    """SPDX 2.3 as GitHub's dependency graph and Syft write it: purls in externalRefs, versions in versionInfo."""
    doc = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "com.github.example/shop",
        "packages": [
            {
                "SPDXID": "SPDXRef-root",
                "name": "shop",
                "versionInfo": "main",
                "externalRefs": _purl("pkg:github/example/shop@main"),
            },
            {
                "SPDXID": "SPDXRef-log4j",
                "name": "log4j-core",
                "versionInfo": "2.14.1",
                "externalRefs": _purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
            },
            {
                "SPDXID": "SPDXRef-yaml",
                "name": "pyyaml",
                "versionInfo": "5.3",
                "externalRefs": _purl("pkg:pypi/pyyaml"),
            },
            {"SPDXID": "SPDXRef-nopurl", "name": "vendored", "versionInfo": "1.0"},
            "not-a-package",
        ],
    }
    p = tmp_path / "shop.spdx.json"
    p.write_text(json.dumps(doc))
    comps, skipped = load_components(p)
    assert [(c.app, c.ecosystem, c.name, c.version, c.scope) for c in comps] == [
        ("com.github.example/shop", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", None),
        ("com.github.example/shop", "PyPI", "pyyaml", "5.3", None),  # version from versionInfo when the purl has none
    ]
    assert skipped == {"unsupported_ecosystem": 1, "no_purl": 1, "malformed": 1}
