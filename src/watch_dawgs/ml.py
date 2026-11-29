"""Stage 9 experiment: forecast which CVEs CISA will add to KEV, using only data known at the time. It is
for research only and never feeds the risk score.

Question: of the CVEs EPSS lists on date t that are not yet in CISA KEV, which will CISA add within H days?
Features come only from EPSS files dated <= t. Labels come only from KEV `dateAdded` in (t, t + H].
CVSS, CWE and NVD references are excluded: only today's versions are available, and exploit references
are often added after exploitation, so they would leak the label.
"""

import csv
import gzip
import math
from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path

from . import feeds

HISTORY_URL = "https://epss.empiricalsecurity.com/epss_scores-{d}.csv.gz"
FEATURES = (
    "log_epss",
    "percentile",
    "log_epss_prev",
    "delta_percentile",
    "new_since_prev",
    "months_known",
    "id_age_years",
)
# Known only after t, or derived from the label: must never be features (asserted by tests).
PROHIBITED = {"kev_date_added", "date_added", "due_date", "known_ransomware", "label", "epss_next", "kev"}
MODELS = ("epss", "logreg", "hgb")

Scores = dict[str, tuple[float, float]]  # cve -> (epss, percentile)


# --- data ---


def quarter_starts(start: date, end: date) -> list[date]:
    out, d = [], date(start.year, ((start.month - 1) // 3) * 3 + 1, 1)
    while d <= end:
        if d >= start:
            out.append(d)
        d = date(d.year + (d.month + 2) // 12, (d.month + 2) % 12 + 1, 1)
    return out


def month_before(d: date) -> date:
    return (d.replace(day=1) - timedelta(days=1)).replace(day=1)


def history_path(d: date) -> Path:
    return feeds.data_dir() / "raw" / "epss_history" / f"epss_scores-{d.isoformat()}.csv.gz"


def fetch_history(dates: list[date]) -> list[tuple[date, str]]:
    """Download each dated EPSS file once. If a day is missing upstream, use the nearest earlier day (up to 7
    days back): still point-in-time. Substitutions are recorded in substitutions.json next to the files."""
    import json
    import urllib.error

    subs_path = history_path(date(2000, 1, 1)).parent / "substitutions.json"
    subs = json.loads(subs_path.read_text(encoding="utf-8")) if subs_path.exists() else {}
    results = []
    for d in sorted(set(dates)):
        path = history_path(d)
        if path.exists():
            results.append((d, "cached"))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".partial")
        for back in range(8):
            day = d - timedelta(days=back)
            try:
                with feeds.open_url(HISTORY_URL.format(d=day.isoformat()), {}, 120) as r, tmp.open("wb") as f:
                    f.write(r.read())
                break
            except urllib.error.HTTPError as e:
                if e.code not in (403, 404):
                    raise
        else:
            raise feeds.FeedError(f"no EPSS file within 7 days before {d}")
        load_scores(tmp)  # validate before keeping
        tmp.replace(path)
        if day != d:
            subs[d.isoformat()] = day.isoformat()
            subs_path.write_text(json.dumps(subs, indent=1), encoding="utf-8")
        results.append((d, "new" if day == d else f"new (from {day})"))
    return results


def load_scores(path: Path) -> Scores:
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        rows = csv.reader(line for line in f if not line.startswith("#"))
        header = next(rows)
        i_cve, i_epss, i_pct = header.index("cve"), header.index("epss"), header.index("percentile")
        return {r[i_cve]: (float(r[i_epss]), float(r[i_pct])) for r in rows}


def kev_added(kev: dict[str, dict]) -> dict[str, date]:
    return {cve: date.fromisoformat(v["dateAdded"]) for cve, v in kev.items()}


def build_rows(
    t: date, now: Scores, prev: Scores, first_seen: dict[str, date], added: dict[str, date], horizon: int
) -> tuple[list[list[float]], list[bool]]:
    """Rows for date t. `now`, `prev` and `first_seen` must hold only data dated <= t."""
    end = t + timedelta(days=horizon)
    X, y = [], []
    for cve, (epss, pct) in now.items():
        when = added.get(cve)
        if when is not None and when <= t:
            continue  # already known exploited at t: nothing to forecast
        before = prev.get(cve)
        p_epss, p_pct = before if before else (epss, pct)
        months = (t.year - first_seen[cve].year) * 12 + t.month - first_seen[cve].month
        X.append(
            [
                math.log10(max(epss, 1e-5)),
                pct,
                math.log10(max(p_epss, 1e-5)),
                pct - p_pct,
                float(before is None),
                float(months),
                float(t.year - int(cve.split("-")[1])),
            ]
        )
        y.append(when is not None and t < when <= end)
    return X, y


def build_dataset(
    dates: list[date],
    horizon: int,
    added: dict[str, date],
    load: Callable[[date], Scores] = lambda d: load_scores(history_path(d)),
):
    """[(t, X, y)] for each date. Files are read in date order, so every row sees only data dated <= t."""
    import numpy as np

    wanted = set(dates)
    files = sorted(wanted | {month_before(d) for d in dates})
    first_seen: dict[str, date] = {}
    loaded: dict[date, Scores] = {}
    out = []
    for d in files:
        scores = loaded[d] = load(d)
        for cve in scores:
            first_seen.setdefault(cve, d)
        if d in wanted:
            X, y = build_rows(d, scores, loaded[month_before(d)], first_seen, added, horizon)
            out.append((d, np.asarray(X, dtype=np.float32), np.asarray(y, dtype=bool)))
        for old in [k for k in loaded if k < month_before(d)]:
            del loaded[old]  # keep memory to two files
    return out


# --- evaluation ---


def _recall_at(y, score, k: int) -> float | None:
    import numpy as np

    pos = int(y.sum())
    if not pos:
        return None
    top = np.argsort(-score, kind="stable")[:k]
    return round(float(y[top].sum()) / pos, 4)


def _fit(name: str, X, y):
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    if name == "logreg":
        return make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)).fit(X, y)
    return HistGradientBoostingClassifier(random_state=7).fit(X, y)  # defaults: no tuning on test data


def evaluate(dataset, horizon: int, test_from: date, ks=(100, 1000)) -> dict:
    """Rolling origin: each test date T trains only on dates t with t + horizon <= T (labels known by T)."""
    import numpy as np
    from sklearn.metrics import average_precision_score, brier_score_loss

    rows, pooled = [], {m: {"y": [], "s": []} for m in MODELS}
    for T, X_test, y_test in [r for r in dataset if r[0] >= test_from]:
        train = [(X, y) for t, X, y in dataset if t + timedelta(days=horizon) <= T]
        if not train or not y_test.any():
            continue
        X_train, y_train = np.vstack([x for x, _ in train]), np.concatenate([y for _, y in train])
        row = {
            "date": T.isoformat(),
            "candidates": len(y_test),
            "positives": int(y_test.sum()),
            "train_dates": len(train),
            "train_positives": int(y_train.sum()),
        }
        for m in MODELS:
            score = 10 ** X_test[:, 0] if m == "epss" else _fit(m, X_train, y_train).predict_proba(X_test)[:, 1]
            row[m] = {"ap": round(float(average_precision_score(y_test, score)), 4)} | {
                f"recall@{k}": _recall_at(y_test, score, k) for k in ks
            }
            if m != "epss":
                row[m]["brier"] = round(float(brier_score_loss(y_test, score)), 6)
                row[m]["expected_vs_actual"] = [round(float(score.sum()), 1), int(y_test.sum())]
            pooled[m]["y"].append(y_test)
            pooled[m]["s"].append(score)
        rows.append(row)
    summary = {}
    for m in MODELS:
        if not pooled[m]["y"]:
            continue
        summary[m] = {
            "mean_ap": round(float(np.mean([r[m]["ap"] for r in rows])), 4),
            **{f"recall@{k}_per_date": round(float(np.mean([r[m][f"recall@{k}"] for r in rows])), 4) for k in ks},
        }
    if rows:
        # Bootstrap over test dates (seeded): the question is whether a lead holds across time, not within one date.
        idx = np.random.default_rng(7).integers(0, len(rows), size=(2000, len(rows)))
        ap = {m: np.array([r[m]["ap"] for r in rows]) for m in summary}

        def ci(v) -> list[float]:
            return [round(float(x), 4) for x in np.percentile(v[idx].mean(axis=1), [2.5, 97.5])]

        for m in summary:
            summary[m]["mean_ap_ci95"] = ci(ap[m])
            if m != "epss":
                d = ap[m] - ap["epss"]
                summary[m]["vs_epss"] = {
                    "wins": int((d > 0).sum()),
                    "losses": int((d < 0).sum()),
                    "ties": int((d == 0).sum()),
                    "mean_ap_diff_ci95": ci(d),
                }
    return {
        "horizon_days": horizon,
        "test_from": test_from.isoformat(),
        "features": list(FEATURES),
        "summary": summary,
        "by_date": rows,
    }
