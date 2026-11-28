from conftest import index, rec
from watch_dawgs.evaluate import matcher_eval, sample_queries, sensitivity
from watch_dawgs.scoring import load_policy, score

POLICY = load_policy()


def test_sample_is_reproducible_and_uses_advisory_versions():
    idx = index(
        rec("A-1", "Alpha", [{"introduced": "1.0"}, {"fixed": "1.2"}], versions=["1.0", "1.1"]),
        rec("B-1", "beta", [{"introduced": "0"}, {"last_affected": "3.0"}]),
    )
    q1 = sample_queries(idx, ["PyPI"], 10, seed=1)
    assert q1 == sample_queries(idx, ["PyPI"], 10, seed=1)
    assert {(e, n) for e, n, _ in q1} == {("PyPI", "Alpha"), ("PyPI", "beta")}  # original names, not normalized
    assert all(v in {"1.0", "1.1", "1.2", "3.0"} for _, _, v in q1)  # never the "0" sentinel


def test_matcher_eval_metrics_and_causes():
    idx = index(
        rec("A-1", "pkg", [{"introduced": "0"}, {"fixed": "2.0"}], modified="2026-01-01T00:00:00Z"),
        rec("B-1", "pkg", [{"introduced": "0"}, {"fixed": "2.0"}], modified="2026-01-01T00:00:00Z"),
        rec("C-1", "other", [{"introduced": "0"}, {"fixed": "1.0"}], modified="2026-01-01T00:00:00Z"),
    )
    queries = [("PyPI", "pkg", "1.0"), ("PyPI", "other", "0.5"), ("PyPI", "other", "not a version!!")]

    def oracle(qs):
        return [
            {"A-1": "2026-01-01T00:00:00Z", "NEW-1": "2026-11-28T00:00:00Z"},  # B-1 missing: oracle dropped it
            {"C-1": "2026-01-01T00:00:00Z"},
            {"C-1": "2026-01-01T00:00:00Z"},  # we cannot parse the version
        ]

    def lookup(vid):
        return {"id": vid, "modified": "2026-11-27T00:00:00Z"}  # B-1 changed upstream after our snapshot

    r = matcher_eval(idx, queries, oracle=oracle, lookup=lookup)
    assert r["raw"]["all"] == {"tp": 2, "fp": 1, "fn": 2, "precision": 0.6667, "recall": 0.5}
    assert r["excluding_snapshot_drift"]["all"] == {"tp": 2, "fp": 0, "fn": 1, "precision": 1.0, "recall": 0.6667}
    assert r["causes"] == {"changed_since_snapshot": 1, "not_in_snapshot": 1, "unparseable_version": 1}


def _finding(**kw):
    base = dict(cvss=7.5, cvss_source="nvd", epss=0.1, kev=False, criticality=1.0, exposure="internet", scope="runtime")
    return {"score": score(POLICY, **{**base, **kw})}


def test_sensitivity_flags_boundary_findings():
    boundary = _finding(cvss=9.8, epss=0.5)  # risk 80.2, just inside P0
    safe = _finding(cvss=10.0, epss=0.94, kev=True)  # KEV override: never moves
    rows = {(r["param"], r["delta"]): r for r in sensitivity([boundary, safe], POLICY)}
    assert len(rows) == 8
    assert (rows[("weights.severity", -0.1)]["changed"], rows[("weights.severity", -0.1)]["down"]) == (1, 1)
    assert rows[("weights.severity", 0.1)]["changed"] == 0
    assert rows[("scope.dev", 0.1)]["changed"] == 0
