"""Scan pipeline: components -> matched vulnerability groups -> scored findings -> upgrade plans."""

from .osv import OsvIndex, match, severity_inputs
from .planner import plan_upgrades
from .scoring import resolve_cvss, score

BAND_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def run_scan(components, index: OsvIndex, kev: dict, epss: dict, policy: dict, nvd_score=lambda cve: None) -> dict:
    findings, unevaluated = [], 0
    for c in components:
        groups, n = match(index, c.ecosystem, c.name, c.version)
        unevaluated += n
        for g in groups:
            vectors, labels = severity_inputs(g)
            cvss, cvss_source = resolve_cvss(g.cves, vectors, labels, nvd_score, policy)
            epss_values = [epss[x] for x in g.cves if x in epss]
            kev_entries = [kev[x] for x in g.cves if x in kev]
            breakdown = score(
                policy,
                cvss=cvss,
                cvss_source=cvss_source,
                epss=max(epss_values) if epss_values else None,
                epss_missing_reason="no CVE alias" if not g.cves else "CVE not in EPSS snapshot",
                kev=bool(kev_entries),
                criticality=c.criticality,
                exposure=c.exposure,
                scope=c.scope,
            )
            findings.append(
                {
                    "app": c.app,
                    "owner_team": c.owner_team,
                    "ecosystem": c.ecosystem,
                    "package": c.name,
                    "version": c.version,
                    "purl": c.purl,
                    "vuln_group": g.key,
                    "ids": list(g.ids),
                    "cves": list(g.cves),
                    "summary": g.summary,
                    "match_type": g.match_type,
                    "fixed": g.fixed,
                    "evidence_record_ids": list(g.record_ids),
                    "matches": [
                        {
                            "record_id": h.record["id"],
                            "match_type": h.match_type,
                            "introduced": h.introduced,
                            "fixed": h.fixed,
                            "last_affected": h.last_affected,
                        }
                        for h in g.hits
                    ],
                    "kev": {
                        "date_added": min(e.get("dateAdded", "") for e in kev_entries),
                        "ransomware": any(e.get("knownRansomwareCampaignUse") == "Known" for e in kev_entries),
                    }
                    if kev_entries
                    else None,
                    "score": breakdown,
                }
            )
    findings.sort(key=lambda f: (BAND_ORDER[f["score"]["band"]], -f["score"]["risk"], f["package"], f["vuln_group"]))
    bands = {b: sum(f["score"]["band"] == b for f in findings) for b in BAND_ORDER}
    return {
        "findings": findings,
        "plans": plan_upgrades(findings, index),
        "stats": {
            "components": len(components),
            "findings": len(findings),
            "by_band": bands,
            "with_assumptions": sum(bool(f["score"]["assumptions"]) for f in findings),
            "unevaluated_ranges": unevaluated,
            "quarantined_records": len(index.quarantined),
        },
    }
