import itertools
from importlib import resources

import pytest

from watch_dawgs.scoring import load_policy, resolve_cvss, score

POLICY = load_policy()
EPSS_STEPS = [0.0, 0.0004, 0.01, 0.05, 0.2, 0.5, 0.9, 1.0]
OTHER = list(
    itertools.product(
        [0.0, 3.1, 7.5, 9.8, 10.0],
        [False, True],
        [0.5, 0.75, 1.0],
        ["internet", "internal", "isolated"],
        ["runtime", "dev"],
    )
)


def s(**kw):
    base = dict(cvss=7.5, cvss_source="nvd", epss=0.1, kev=False, criticality=1.0, exposure="internet", scope="runtime")
    return score(POLICY, **{**base, **kw})


def test_known_values():
    log4shell = s(cvss=10.0, epss=0.94, kev=True)
    assert (log4shell["risk"], log4shell["band"], log4shell["override"]) == (100.0, "P0", True)
    low_epss = s(cvss=9.8, epss=0.01)  # V = 0.35*0.98 + 0.65*0.1 = 0.408
    assert (low_epss["risk"], low_epss["band"]) == (40.8, "P2")
    assert s(cvss=9.8, epss=0.5)["band"] == "P0"  # 80.2


def test_bounds_and_epss_monotonicity():
    for cvss, kev, crit, exp, scope in OTHER:
        risks = [s(cvss=cvss, epss=e, kev=kev, criticality=crit, exposure=exp, scope=scope)["risk"] for e in EPSS_STEPS]
        assert all(0 <= r <= 100 for r in risks)
        assert risks == sorted(risks), (cvss, kev, crit, exp, scope)


def test_kev_never_scores_below_non_kev():
    for (cvss, _, crit, exp, scope), e in itertools.product(OTHER, EPSS_STEPS):
        kw = dict(cvss=cvss, epss=e, criticality=crit, exposure=exp, scope=scope)
        assert s(kev=True, **kw)["risk"] >= s(kev=False, **kw)["risk"]


def test_context_multipliers_are_monotonic():
    assert s(criticality=0.5)["risk"] < s(criticality=0.75)["risk"] < s(criticality=1.0)["risk"]
    assert s(exposure="isolated")["risk"] < s(exposure="internal")["risk"] < s(exposure="internet")["risk"]
    assert s(scope="dev")["risk"] < s(scope="runtime")["risk"]


def test_override_forces_p0_only_when_kev_internet_runtime():
    weak = dict(cvss=0.0, epss=0.0, kev=True, criticality=0.5)
    assert s(**weak)["band"] == "P0" and s(**weak)["risk"] == 32.5
    assert s(**weak, exposure="internal")["band"] == "P3"
    assert s(**weak, scope="dev")["override"] is False


def test_missing_inputs_become_explicit_assumptions():
    b = score(
        POLICY,
        cvss=None,
        cvss_source=None,
        epss=None,
        epss_missing_reason="no CVE alias",
        kev=False,
        criticality=None,
        exposure=None,
        scope=None,
    )
    assert len(b["assumptions"]) == 5
    assert any("no CVE alias" in a for a in b["assumptions"])
    assert b["inputs"] == {
        "cvss": 5.0,
        "cvss_source": "default",
        "epss": 0.1,
        "kev": False,
        "criticality": 0.75,
        "exposure": "internet",
        "scope": "runtime",
    }
    assert s()["assumptions"] == []


@pytest.mark.parametrize(
    "bad", [dict(criticality=0.2), dict(exposure="dmz"), dict(epss=1.5), dict(cvss=11.0), dict(scope="test")]
)
def test_invalid_inputs_rejected(bad):
    with pytest.raises(ValueError):
        s(**bad)


def test_policy_validation(tmp_path):
    path = tmp_path / "p.toml"
    good = resources.files("watch_dawgs").joinpath("policies/scoring_v1.toml").read_text()
    path.write_text(good.replace("exploit = 0.65", "exploit = 0.75"))
    with pytest.raises(ValueError, match="sum to 1"):
        load_policy(path)
    path.write_text(good.replace("[bands]", "[bandz]"))
    with pytest.raises(ValueError, match="missing"):
        load_policy(path)


def test_cvss_fallback_chain_order():
    nvd = {"CVE-2021-0001": 9.1}.get
    v98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert resolve_cvss(["CVE-2021-0001"], [v98], ["LOW"], nvd, POLICY) == (9.1, "nvd")
    assert resolve_cvss(["CVE-2021-0002"], [v98], ["LOW"], nvd, POLICY) == (9.8, "osv_cvss_v3")
    assert resolve_cvss([], ["garbage"], ["MODERATE"], nvd, POLICY) == (5.5, "ghsa_label")
    assert resolve_cvss([], [], ["UNKNOWN"], nvd, POLICY) == (None, None)
