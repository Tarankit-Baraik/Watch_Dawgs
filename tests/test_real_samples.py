"""Real SBOMs from public repos (Syft 1.57.2 and GitHub's dependency graph), kept in samples/real_test_samples.
Every one must keep parsing to the same components; the counts catch parser regressions on real-world quirks
(range versions, packages without versions or purls, unsupported purl types)."""

from pathlib import Path

import pytest

from watch_dawgs.sbom import load_components

SAMPLES = Path(__file__).parents[1] / "samples" / "real_test_samples"
EXPECTED = {  # file: (components, skipped)
    "github-Tarankit-Baraik_Watch_Dawgs.spdx.json": (60, {"no_version": 12, "unsupported_ecosystem": 4}),
    "github-appsecco_dvna.spdx.json": (19, {"unsupported_ecosystem": 1}),
    "github-snyk-labs_java-goof.spdx.json": (33, {"no_version": 10, "unsupported_ecosystem": 5}),
    "github-snyk-labs_nodejs-goof.spdx.json": (980, {"unsupported_ecosystem": 7}),
    "syft-OWASP_NodeGoat@master.cdx.json": (381, {"unsupported_ecosystem": 6, "no_purl": 3}),
    "syft-WebGoat_WebGoat@v8.0.0.cdx.json": (67, {"no_purl": 27}),
    "syft-anxolerd_dvpwa@master.cdx.json": (20, {"no_purl": 1}),
    "syft-gin-gonic_gin@v1.6.0.spdx.json": (8, {"no_purl": 1}),
    "syft-spring-projects_spring-petclinic@1.5.x.spdx.json": (17, {"no_purl": 1}),
    "syft-we45_Vulnerable-Flask-App@master.spdx.json": (28, {"unsupported_ecosystem": 4, "no_purl": 1}),
}


def test_every_sample_is_listed():
    assert sorted(p.name for p in SAMPLES.glob("*.json")) == sorted(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_real_sample_parses(name):
    components, skipped = load_components(SAMPLES / name)
    assert (len(components), skipped) == EXPECTED[name]
    assert all(c.version and c.name for c in components)
