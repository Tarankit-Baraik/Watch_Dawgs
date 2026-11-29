"""Plans one upgrade per component. Each target version is checked again against every advisory, so the
plan never suggests a version that is still vulnerable."""

from collections import defaultdict

from .osv import OsvIndex, match
from .versions import VersionError, key_for, major

MAX_BUMPS = 10


def plan_upgrades(findings: list[dict], index: OsvIndex) -> list[dict]:
    """Group findings by component and propose the smallest clean upgrade, ranked by risk removed."""
    by_component = defaultdict(list)
    for f in findings:
        by_component[(f["app"], f["ecosystem"], f["package"], f["version"])].append(f)

    plans = []
    for (app, eco, name, current), fs in by_component.items():
        base = {"app": app, "ecosystem": eco, "package": name, "current": current}
        key = key_for(eco)
        fixes = [f["fixed"] for f in fs if f["fixed"]]
        if not fixes:
            plans.append(
                {
                    **base,
                    "target": None,
                    "status": "no_known_fix",
                    "major_jump": None,
                    "clears": [],
                    "remaining_at_target": sorted(f["vuln_group"] for f in fs),
                    "risk_removed": 0.0,
                }
            )
            continue
        target = max(fixes, key=key)
        remaining, _ = match(index, eco, name, target)
        bumps = 0
        while bumps < MAX_BUMPS and any(g.fixed for g in remaining):
            target = max((g.fixed for g in remaining if g.fixed), key=key)
            remaining, _ = match(index, eco, name, target)
            bumps += 1
        left_ids = {i for g in remaining for i in g.ids}
        cleared = [f for f in fs if not left_ids.intersection(f["ids"])]
        try:
            major_jump = major(eco, current) != major(eco, target)
        except VersionError:
            major_jump = None
        plans.append(
            {
                **base,
                "target": target,
                "status": "clean" if not remaining else "residual",
                "major_jump": major_jump,
                "clears": [f["vuln_group"] for f in cleared],
                "remaining_at_target": sorted(g.key for g in remaining),
                "risk_removed": round(sum(f["score"]["risk"] for f in cleared), 2),
            }
        )
    return sorted(plans, key=lambda p: (-p["risk_removed"], p["package"]))
