"""CVSS v3.x base score from a vector string (FIRST CVSS v3.1 specification, section 7)."""

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    # shortcut: v3.0 vectors use the v3.1 Roundup; differences are at most 0.1 in rare cases.
    parts = vector.strip().split("/")
    if not parts[0].startswith("CVSS:3."):
        raise ValueError(f"not a CVSS v3 vector: {vector!r}")
    try:
        m = dict(p.split(":", 1) for p in parts[1:])
        scope = m["S"]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * _PR[scope][m["PR"]] * _UI[m["UI"]]
    except (KeyError, ValueError) as e:
        raise ValueError(f"incomplete or invalid CVSS v3 vector: {vector!r}") from e
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    total = impact + expl if scope == "U" else 1.08 * (impact + expl)
    return _roundup(min(total, 10))
