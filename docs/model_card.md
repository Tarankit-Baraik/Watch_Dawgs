# Model card: KEV-addition forecast (Stage 9, not shipped)

**Status:** evaluated, and **not used in the product**. We tried to predict which CVEs CISA would add to KEV next, using only what EPSS knew at the time. No model beat EPSS reliably, so this card reports a negative result. The risk score (policy v1) does not use it and never will without a new evaluation. Code: `src/watch_dawgs/ml.py`; tests: `tests/test_ml.py`; numbers: [evaluation.md §8](evaluation.md#8-kev-addition-forecast-stage-9-ml-lane).

## Question

On date t, of the CVEs that EPSS lists and that are not yet in CISA KEV, which will CISA add to KEV within the next H days (H = 30 or 90)?

## Intended use

- An advisory research signal, answering one question: does a model trained on EPSS history rank future KEV additions better than EPSS itself?
- **Out of scope:** prioritising real findings, replacing EPSS or KEV, or any per-CVE claim that something "will be exploited". The output is a ranking over about 300,000 CVEs, with roughly 1 positive per 10,000.

## Data

| Source | Use | Notes |
|---|---|---|
| Dated EPSS files (`epss_scores-YYYY-MM-DD.csv.gz`), 36 files | Features | One per quarter start from 2022-07-01 to 2026-10-01, plus the file one month earlier for each. If a day was missing, the nearest earlier day was used (point-in-time); one substitution: 2024-12-01 → 2024-11-30 (`substitutions.json`). |
| CISA KEV snapshot of 2026-11-28 (1,808 entries) | Labels only | Only `dateAdded` is used. |

- **Prediction dates:** quarterly. Only dates whose full label window ends before the KEV snapshot are used: 17 dates for H = 90 and 18 for H = 30.
- **Candidates per date:** 270,526 to 379,952 CVEs (EPSS-listed at t and not in KEV by t).
- **Label:** KEV `dateAdded` in (t, t + H].

## Features (all from EPSS files dated ≤ t)

`log_epss`, `percentile`, `log_epss_prev` (one month earlier), `delta_percentile`, `new_since_prev` (absent from last month's file), `months_known` (since first seen in the loaded files), `id_age_years` (t minus the CVE ID year).

**Excluded on purpose:** CVSS, CWE and NVD references. Only today's versions of those are available, and exploit references are often added *after* exploitation, so they would leak the label.

## Leakage controls

- Files are read in date order, and rows for t are built before any later file is loaded.
- **Tests:**
  - Tampering with every file dated after t leaves the rows for t unchanged.
  - The label window edges are checked: a CVE added on t is excluded as already known; t + 1 and t + H are positive; t + H + 1 is negative.
  - No feature name is in the prohibited set (KEV dates, due dates, ransomware flags, future EPSS).
- **Rolling origin:** each test date T trains only on dates t with t + H ≤ T, so every training label was already known at T.
- Default hyperparameters only (no tuning against test dates).

## Models

1. **EPSS** at t, as is (the baseline).
2. **Logistic regression** on standardised features.
3. **`HistGradientBoostingClassifier`** with default settings.

Test dates start 2025-01-01: 7 for H = 90 and 8 for H = 30.

## Results (29 Nov 2026)

Mean average precision over test dates, with a 95% bootstrap CI over dates (2,000 resamples, seed 7). Random ranking scores about 0.0001.

| H | EPSS | Logistic regression | Gradient boosting | Logreg − EPSS (95% CI) | Logreg vs EPSS by date (wins/losses/ties) |
|---|---|---|---|---|---|
| 90 days | 0.0057 [0.0008, 0.0123] | 0.0125 [0.0035, 0.0232] | 0.0012 [0.0006, 0.0018] | [−0.0044, +0.0201] | 4 / 3 / 0 |
| 30 days | 0.0080 [0.0003, 0.0191] | 0.0130 [0.0006, 0.0320] | 0.0005 [0.0002, 0.0008] | [−0.0156, +0.0280] | 3 / 3 / 2 |

- **Logistic regression's lead is not reliable.** The difference CI includes zero at both horizons. Most of the lead comes from two dates (2026-01-01 and 2026-07-01).
- **Gradient boosting is reliably worse than EPSS.** Its difference CI lies below zero.
- **Calibration:** logistic regression's expected positive count per date stays within about 2× of the actual count at 90 days, and within 5× at 30 days. Gradient boosting overpredicts by up to 80× (1,877 expected vs. 23 actual at 90 days on 2025-04-01).

## Limitations

- **EPSS model shifts.** EPSS v3 replaced v2 in March 2023, and v4 replaced v3 on 17 March 2025. The training rows mix model versions, and every test date from 2025-04-01 is scored by v4. 2025-04-01 is exactly where gradient boosting's calibration collapses, so trees that split on raw EPSS levels probably do not transfer across versions.
- **Coverage.** Only CVEs already listed in EPSS at t can be candidates. Just 43% of KEV additions in the 90-day windows (209 of 487) and 57% in the 30-day windows (106 of 187) were candidates. The rest were CVEs published after t, and no model of this kind can forecast them.
- **Small test set.** 7–8 dates and 6–37 positives per date. The bootstrap resamples dates only; it ignores the variance from the few positives within each date.
- **Censored history.** `months_known` starts at the first loaded file (2022-06-01), so every older CVE looks the same age.
- **One label source.** KEV records CISA's confirmation of exploitation, not exploitation itself. Labels lag the event and carry CISA's own priorities.

## What the evaluation does show

EPSS's top 1,000 CVEs at t contained only about 10% of the candidates that CISA added within the next 90 days. Most KEV additions had a low EPSS score before they were added. That fits EPSS reacting to observed exploitation more than predicting it. It is also why [evaluation.md §5](evaluation.md#5-calibration-against-kev) refuses to calibrate against today's EPSS.

## Reproduce

```powershell
.venv\Scripts\pip install -e .[ml]
.venv\Scripts\watch-dawgs ingest kev
.venv\Scripts\watch-dawgs ingest epss-history
.venv\Scripts\watch-dawgs eval ml --horizon 90 --out out/eval/ml-h90.json
.venv\Scripts\watch-dawgs eval ml --horizon 30 --out out/eval/ml-h30.json
```

Each run takes about 2 minutes. The KEV snapshot date sets the last usable prediction date, so a later snapshot adds test dates and changes the numbers.
