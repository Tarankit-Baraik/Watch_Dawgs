"""Risk scoring from a versioned policy file. Every score comes with its full breakdown and the assumptions
behind it. No ML and no LLM are involved."""

import math
import tomllib
from importlib import resources

from .cvss import base_score

EXPOSURES = ("internet", "internal", "isolated")
SCOPES = ("runtime", "dev")


def load_policy(path=None) -> dict:
    if path:
        with open(path, "rb") as f:
            policy = tomllib.load(f)
    else:
        policy = tomllib.loads(resources.files("watch_dawgs").joinpath("policies/scoring_v1.toml").read_text())
    validate_policy(policy)
    return policy


def validate_policy(p: dict) -> None:
    try:
        w, d, b = p["weights"], p["defaults"], p["bands"]
        checks = [
            (isinstance(p["version"], str) and p["version"], "version must be a non-empty string"),
            (math.isclose(w["severity"] + w["exploit"], 1.0), "weights must sum to 1"),
            (set(p["exposure"]) == set(EXPOSURES), f"exposure keys must be {EXPOSURES}"),
            (set(p["scope"]) == set(SCOPES), f"scope keys must be {SCOPES}"),
            (
                all(0 <= x <= 1 for x in [*w.values(), *p["exposure"].values(), *p["scope"].values()]),
                "weights and multipliers must be within [0, 1]",
            ),
            (100 >= b["P0"] > b["P1"] > b["P2"] > 0, "bands must satisfy 100 >= P0 > P1 > P2 > 0"),
            (0 <= d["cvss"] <= 10 and 0 <= d["epss"] <= 1 and 0.5 <= d["criticality"] <= 1.0, "defaults out of range"),
            (d["exposure"] in EXPOSURES and d["scope"] in SCOPES, "default exposure/scope invalid"),
            (all(0 <= x <= 10 for x in p["ghsa_severity"].values()), "ghsa_severity must be within [0, 10]"),
        ]
    except (KeyError, TypeError) as e:
        raise ValueError(f"scoring policy missing or malformed key: {e}") from e
    for ok, msg in checks:
        if not ok:
            raise ValueError(f"invalid scoring policy: {msg}")


def resolve_cvss(cves, vectors, labels, nvd_score, policy) -> tuple[float | None, str | None]:
    """CVSS fallback chain: NVD base score, then OSV CVSS v3 vector, then GHSA label."""
    nvd = [s for s in (nvd_score(c) for c in cves) if s is not None]
    if nvd:
        return max(nvd), "nvd"
    computed = []
    for v in vectors:
        try:
            computed.append(base_score(v))
        except ValueError:
            continue  # a bad vector falls through to the next link of the chain
    if computed:
        return max(computed), "osv_cvss_v3"
    mapped = [policy["ghsa_severity"][label] for label in labels if label in policy["ghsa_severity"]]
    if mapped:
        return max(mapped), "ghsa_label"
    return None, None


def score(
    policy: dict,
    *,
    cvss,
    cvss_source,
    epss,
    kev: bool,
    criticality,
    exposure,
    scope,
    epss_missing_reason: str = "not available",
) -> dict:
    d, assumptions = policy["defaults"], []
    if cvss is None:
        cvss, cvss_source = d["cvss"], "default"
        assumptions.append(f"CVSS unknown; policy default {cvss}")
    if epss is None and not kev:
        epss = d["epss"]
        assumptions.append(f"EPSS unavailable ({epss_missing_reason}); policy default {epss}")
    if criticality is None:
        criticality = d["criticality"]
        assumptions.append(f"asset criticality not supplied; policy default {criticality}")
    if exposure is None:
        exposure = d["exposure"]
        assumptions.append(f"asset exposure not supplied; assumed {exposure}")
    if scope is None:
        scope = d["scope"]
        assumptions.append(f"dependency scope unknown; assumed {scope}")

    if not 0 <= cvss <= 10:
        raise ValueError(f"CVSS out of range: {cvss}")
    if epss is not None and not 0 <= epss <= 1:
        raise ValueError(f"EPSS out of range: {epss}")
    if not 0.5 <= criticality <= 1.0:
        raise ValueError(f"criticality must be within [0.5, 1.0]: {criticality}")
    if exposure not in EXPOSURES or scope not in SCOPES:
        raise ValueError(f"invalid exposure/scope: {exposure!r}/{scope!r}")

    w = policy["weights"]
    s = cvss / 10
    e = 1.0 if kev else min(1.0, math.sqrt(epss))
    v = w["severity"] * s + w["exploit"] * e
    c = criticality * policy["exposure"][exposure] * policy["scope"][scope]
    risk = round(100 * v * c, 2)
    override = kev and exposure == "internet" and scope == "runtime"
    bands = policy["bands"]
    band = "P0" if override else next((b for b in ("P0", "P1", "P2") if risk >= bands[b]), "P3")
    return {
        "scoring_version": policy["version"],
        "risk": risk,
        "band": band,
        "override": override,
        "factors": {"S": round(s, 4), "E": round(e, 4), "V": round(v, 4), "C": round(c, 4)},
        "inputs": {
            "cvss": cvss,
            "cvss_source": cvss_source,
            "epss": epss,
            "kev": kev,
            "criticality": criticality,
            "exposure": exposure,
            "scope": scope,
        },
        "assumptions": assumptions,
    }
