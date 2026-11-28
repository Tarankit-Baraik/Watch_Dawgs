"""Stage 9: point-in-time dataset, leakage controls and rolling-origin evaluation (synthetic data, no network)."""

import random
from datetime import date, timedelta

import numpy as np
import pytest

from watch_dawgs.ml import FEATURES, PROHIBITED, build_dataset, build_rows, evaluate, month_before, quarter_starts

T = date(2024, 1, 1)


def test_dates():
    assert quarter_starts(date(2023, 11, 15), date(2024, 7, 1)) == [
        date(2024, 1, 1),
        date(2024, 4, 1),
        date(2024, 7, 1),
    ]
    assert month_before(date(2024, 1, 1)) == date(2023, 12, 1)


def test_no_prohibited_feature_names():
    assert not (set(FEATURES) & PROHIBITED)


def test_label_window_and_already_exploited_exclusion():
    now = {f"CVE-2023-000{i}": (0.1, 0.5) for i in range(5)}
    added = {
        "CVE-2023-0000": T,  # added on t: already known, excluded
        "CVE-2023-0001": T + timedelta(days=1),  # first day of the window: positive
        "CVE-2023-0002": T + timedelta(days=90),  # last day of the window: positive
        "CVE-2023-0003": T + timedelta(days=91),  # after the window: negative
    }
    first_seen = dict.fromkeys(now, T)
    X, y = build_rows(T, now, {}, first_seen, added, 90)
    assert len(X) == 4 and y == [True, True, False, False]


def _world(seed=1, n=400):
    rng = random.Random(seed)
    dates = quarter_starts(date(2023, 1, 1), date(2024, 10, 1))
    files = sorted(set(dates) | {month_before(d) for d in dates})
    cves = [f"CVE-{2015 + i % 9}-{10000 + i}" for i in range(n)]
    base = {c: rng.random() ** 3 for c in cves}
    scores = {
        d: {c: (min(1.0, base[c] * (0.8 + 0.4 * rng.random())), base[c]) for c in cves[: n // 2 + 40 * k]}
        for k, d in enumerate(files)
    }
    added = {}
    for c in cves:  # high-EPSS CVEs tend to be added to KEV, at a random later date
        if rng.random() < base[c] * 0.5:
            added[c] = files[0] + timedelta(days=rng.randrange(30, 700))
    return dates, scores, added


def test_rows_at_t_ignore_everything_after_t():
    dates, scores, added = _world()
    t = dates[2]
    before = {d: X for d, X, _ in build_dataset(dates, 90, added, load=scores.__getitem__)}[t]
    tampered = {
        d: ({c: (0.99, 0.99) for c in s} | {"CVE-2099-0001": (1.0, 1.0)} if d > t else s) for d, s in scores.items()
    }
    after = {d: X for d, X, _ in build_dataset(dates, 90, added, load=tampered.__getitem__)}[t]
    np.testing.assert_array_equal(before, after)


def test_rolling_origin_trains_only_on_labels_known_by_the_test_date():
    dates, scores, added = _world()
    data = build_dataset(dates, 90, added, load=scores.__getitem__)
    result = evaluate(data, 90, test_from=dates[-2])
    assert result["by_date"], "expected at least one evaluated test date"
    for row in result["by_date"]:
        T_ = date.fromisoformat(row["date"])
        assert row["train_dates"] == sum(1 for t in dates if t + timedelta(days=90) <= T_)
        for m in ("epss", "logreg", "hgb"):
            assert 0 <= row[m]["ap"] <= 1
    s = result["summary"]
    for m in ("epss", "logreg", "hgb"):
        lo, hi = s[m]["mean_ap_ci95"]
        assert lo <= s[m]["mean_ap"] <= hi
    v = s["logreg"]["vs_epss"]
    assert v["wins"] + v["losses"] + v["ties"] == len(result["by_date"])
    assert v["mean_ap_diff_ci95"][0] <= v["mean_ap_diff_ci95"][1]


@pytest.mark.parametrize("horizon", [30, 90])
def test_dataset_shapes(horizon):
    dates, scores, added = _world()
    data = build_dataset(dates, horizon, added, load=scores.__getitem__)
    assert [d for d, _, _ in data] == dates
    assert all(X.shape[1] == len(FEATURES) and len(X) == len(y) for _, X, y in data)
