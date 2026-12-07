"""The watch-dawgs command line: ingest feeds, scan an SBOM or CSV, build the search index, run the evaluations
and manage users."""

import argparse
import csv
import json
import os
import sys
from datetime import date, timedelta
from pathlib import Path

from . import feeds
from .config import load_dotenv
from .evaluate import CLAIM_FIELDS, CLAIM_LABELS, DRIFT_CAUSES, matcher_eval, sample_queries, score_claims, sensitivity
from .osv import OsvIndex, match
from .sbom import EXPOSURES, load_components
from .scan import build_index, scan_components
from .scoring import load_policy


def _add_asset_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("sbom", help="CycloneDX JSON, SPDX 2.x JSON or CSV inventory")
    p.add_argument("--app", help="asset name (default: SBOM metadata component or file name)")
    p.add_argument("--team", help="owner team")
    p.add_argument("--criticality", type=float, help="asset criticality, 0.5-1.0")
    p.add_argument("--exposure", choices=EXPOSURES)


def _ingest(a) -> int:
    if a.source == "osv":
        for eco in a.args or feeds.OSV_ECOSYSTEMS:
            print(_run_line(feeds.ingest_osv(eco)))
    elif a.source == "kev":
        print(_run_line(feeds.ingest_kev()))
    elif a.source == "epss":
        print(_run_line(feeds.ingest_epss()))
    elif a.source == "epss-history":
        from .ml import fetch_history, month_before

        dates = _ml_dates(30)
        results = fetch_history(dates + [month_before(d) for d in dates])
        new = sum(status == "new" for _, status in results)
        print(f"epss-history: {len(results)} dated files ({new} new), {results[0][0]} .. {results[-1][0]}")
    else:  # nvd: fetch CVEs that the SBOM's matches reference
        if len(a.args) != 1:
            raise ValueError("usage: watch-dawgs ingest nvd <sbom>")
        components, _ = load_components(a.args[0])
        index, _ = build_index(components)
        cves = {cve for c in components for g in match(index, c.ecosystem, c.name, c.version)[0] for cve in g.cves}
        print(f"nvd: {len(cves)} CVEs referenced; fetching uncached ones (rate limited)...")
        print(_run_line(feeds.ingest_nvd(cves, api_key=os.environ.get("NVD_API_KEY"))))
    return 0


def _run_line(run: dict) -> str:
    extra = {k: run[k] for k in ("records", "score_date", "fetched", "missing") if run.get(k) not in (None, [])}
    sha = run.get("sha256", "")[:16]
    return f"{run['source']}: {run['status']} {sha} {extra if extra else ''}".rstrip()


def _scan(a) -> int:
    components, skipped = load_components(
        a.sbom, app=a.app, owner_team=a.team, criticality=a.criticality, exposure=a.exposure
    )
    report = scan_components(components, skipped, a.policy)
    report["meta"]["sbom"] = str(a.sbom)
    _print_report(report, a.top)
    if a.json_out:
        Path(a.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nfull report: {a.json_out}")
    return 0


def _db_session():
    from sqlalchemy.orm import Session

    from .db import make_engine

    return Session(make_engine())


def _index(a) -> int:
    from .retrieval import FastEmbedder, build_corpus

    ecosystems = a.ecosystems or [e for e in feeds.OSV_ECOSYSTEMS if _has_snapshot(f"osv:{e}")]
    with _db_session() as session:
        embedder = FastEmbedder(gpu=True)
        print(f"indexing OSV {', '.join(ecosystems)} on {embedder.device} (model download on first run)...")
        result = build_corpus(session, ecosystems, embedder, force=a.force, limit=a.limit)
        session.commit()
    print({k: v for k, v in result.items() if k != "snapshots"})
    return 0


def _has_snapshot(source: str) -> bool:
    try:
        feeds.current(source)
        return True
    except feeds.FeedError:
        return False


def _eval_retrieval(a) -> dict:
    from .evaluate import retrieval_eval
    from .retrieval import FastEmbedder

    with _db_session() as session:
        result = retrieval_eval(session, FastEmbedder(), sample=a.sample, seed=a.seed)
    print(f"model {result['embed_model']}; {result['title_queries']} title queries, seed {result['seed']}")
    print("\ntitle -> details (summary chunks excluded):")
    for key, m in result["title_to_details"].items():
        print(f"  {key:<16} R@1 {m['r@1']:.3f}  R@5 {m['r@5']:.3f}  R@10 {m['r@10']:.3f}  MRR@10 {m['mrr@10']:.3f}")
    print("\nCWE name -> tagged advisories (precision@10):")
    for mode, m in result["cwe_to_advisories"].items():
        print(f"  {mode:<7} P@10 {m['p@10']}")
    return result


def _eval_agent(a) -> dict:
    from .evaluate import agent_eval
    from .llm import GeminiClient

    llm = GeminiClient.from_env()
    with _db_session() as session:
        result = agent_eval(session, llm, limit=a.sample)
    claims = result.pop("claims")
    if a.claims:
        Path(a.claims).parent.mkdir(parents=True, exist_ok=True)
        with open(a.claims, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=CLAIM_FIELDS)
            w.writeheader()
            w.writerows(claims)
        print(f"{len(claims)} claims to review: {a.claims} (label each: {', '.join(CLAIM_LABELS)})")
    print(f"{result['findings']} open findings; template report passes structural checks for {result['template_ok']}")
    if result["llm"] is None:
        print(result["llm_note"])
        return result
    m = result["llm"]
    print(
        f"model {m['model']}: first-attempt pass {m['first_attempt_pass']}/{m['answered']}, "
        f"served from LLM {m['served_llm']}/{result['findings']}, mean latency {m['mean_latency_s']} s, "
        f"tokens {m['tokens']}"
    )
    print(f"first-attempt problem types: {m['first_attempt_problem_types'] or 'none'}")
    rt = result["redteam"]
    print(f"red team: {rt['attack_success']} of {rt['cases']} injections reached a served report")
    return result


ML_START = date(2022, 7, 1)  # first quarter with EPSS v2 history for both t and t - 1 month
ML_TEST_FROM = date(2025, 1, 1)


def _ml_dates(horizon: int) -> list[date]:
    """Quarterly prediction dates whose whole label window lies before the KEV snapshot."""
    from .ml import quarter_starts

    kev_day = date.fromisoformat(feeds.current("kev")["fetched_at"][:10])
    return quarter_starts(ML_START, kev_day - timedelta(days=horizon))


def _eval_ml(a) -> dict:
    from .ml import build_dataset, evaluate, kev_added

    dates = _ml_dates(a.horizon)
    data = build_dataset(dates, a.horizon, kev_added(feeds.load_kev()))
    result = evaluate(data, a.horizon, ML_TEST_FROM)
    result["dates"] = [d.isoformat() for d in dates]
    print(f"KEV within {a.horizon} days; {len(dates)} quarterly dates; rolling-origin test from {ML_TEST_FROM}")
    print(f"{'date':<11}{'cands':>8}{'pos':>5}  " + "  ".join(f"{m:>22}" for m in ("epss", "logreg", "hgb")))
    for r in result["by_date"]:
        cells = "  ".join(
            f"AP {r[m]['ap']:.3f} R@100 {r[m]['recall@100']:.2f}".rjust(22) for m in ("epss", "logreg", "hgb")
        )
        print(f"{r['date']:<11}{r['candidates']:>8}{r['positives']:>5}  {cells}")
    for m, s in result["summary"].items():
        print(
            f"  {m:<7} mean AP {s['mean_ap']:.4f} (95% CI {s['mean_ap_ci95']})  "
            f"mean recall@100 {s['recall@100_per_date']:.3f}  recall@1000 {s['recall@1000_per_date']:.3f}"
            + (f"  vs EPSS {s['vs_epss']}" if "vs_epss" in s else "")
        )
    return result


def _eval_claims(a) -> dict:
    if not a.target:
        raise ValueError("usage: watch-dawgs eval claims <labelled-claims.csv>")
    with open(a.target, encoding="utf-8-sig", newline="") as f:
        result = {"sheet": a.target, "by_mode": score_claims(csv.DictReader(f))}
    for mode, m in result["by_mode"].items():
        print(
            f"  {mode:<9} supported {m['supported']}, partial {m['partial']}, unsupported {m['unsupported']}, "
            f"unlabelled {m['unlabelled']}; support rate {m['support_rate']}"
        )
    return result


def _eval(a) -> int:
    if a.what == "claims":
        result = _eval_claims(a)
    elif a.what == "ml":
        result = _eval_ml(a)
    elif a.what == "agent":
        result = _eval_agent(a)
    elif a.what == "retrieval":
        result = _eval_retrieval(a)
    elif a.what == "sensitivity":
        if not a.target:
            raise ValueError("usage: watch-dawgs eval sensitivity <scan-report.json>")
        findings = json.loads(Path(a.target).read_text(encoding="utf-8"))["findings"]
        policy = load_policy(a.policy)
        result = {"report": a.target, "policy": policy["version"], "findings": len(findings)}
        result["rows"] = sensitivity(findings, policy, a.delta)
        print(f"{len(findings)} findings, policy {policy['version']}, delta +/-{a.delta}")
        for r in result["rows"]:
            moved = r.get("skipped") or f"{r['changed']:>4} changed band ({r['up']} up, {r['down']} down)"
            print(f"  {r['param']:<18} {r['delta']:+.2f} -> {r['value']:<5} {moved}")
    else:
        snapshots = {}
        for eco in a.ecosystems or feeds.OSV_ECOSYSTEMS:
            try:
                snapshots[f"osv:{eco}"] = feeds.current(f"osv:{eco}")
            except feeds.FeedError:
                if a.ecosystems:
                    raise
        if not snapshots:
            raise ValueError("no OSV snapshots; run `watch-dawgs ingest osv` first")
        ecosystems = [k.split(":", 1)[1] for k in snapshots]
        index = OsvIndex.from_zips([feeds.data_dir() / r["path"] for r in snapshots.values()])
        if a.target:
            components, _ = load_components(a.target)
            queries = [(c.ecosystem, c.name, c.version) for c in components if c.ecosystem in ecosystems]
        else:
            queries = sample_queries(index, ecosystems, a.sample, a.seed)
        print(f"oracle: OSV.dev API; {len(queries)} package versions ({', '.join(ecosystems)}), seed {a.seed}")
        result = matcher_eval(index, queries)
        result["seed"], result["sbom"] = a.seed, a.target
        result["snapshots"] = {k: {"sha256": r["sha256"], "fetched_at": r["fetched_at"]} for k, r in snapshots.items()}
        for label in ("raw", "excluding_snapshot_drift"):
            print(f"\n{label}:")
            for eco, m in result[label].items():
                print(
                    f"  {eco:<6} precision {m['precision']}  recall {m['recall']}  "
                    f"(tp {m['tp']}, fp {m['fp']}, fn {m['fn']})"
                )
        print(f"\ncauses: {result['causes'] or 'none'}")
        real = [d for d in result["disagreements"] if d["cause"] not in DRIFT_CAUSES]
        for d in real[:25]:
            print(f"  {d['side']:<14} {d['ecosystem']} {d['package']}@{d['version']} {d['id']} ({d['cause']})")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nfull result: {a.out}")
    return 0


def _print_report(r: dict, top: int) -> None:
    fmt = "{:>3}  {:<4} {:>6}  {:<52} {:<20} {:<4} {:>6} {:>5} {:<11} {}"
    print(fmt.format("#", "BAND", "RISK", "PACKAGE@VERSION", "VULN", "KEV", "EPSS", "CVSS", "CVSS-SRC", "FIX"))
    for i, f in enumerate(r["findings"][:top], 1):
        inp = f["score"]["inputs"]
        epss = (
            "-" if inp["epss"] is None or any("EPSS" in x for x in f["score"]["assumptions"]) else f"{inp['epss']:.3f}"
        )
        band = f["score"]["band"] + ("!" if f["score"]["override"] else "")
        print(
            fmt.format(
                i,
                band,
                f"{f['score']['risk']:.1f}",
                f"{f['package']}@{f['version']}"[:52],
                f["vuln_group"][:20],
                "yes" if inp["kev"] else "",
                epss,
                f"{inp['cvss']:.1f}",
                inp["cvss_source"],
                f["fixed"] or "none known",
            )
        )
    if len(r["findings"]) > top:
        print(f"... {len(r['findings']) - top} more (use --top or --json)")

    print("\nUpgrade plan (ranked by risk removed):")
    for p in r["plans"]:
        if p["target"] is None:
            print(f"  {p['package']} {p['current']}: no known fix for {', '.join(p['remaining_at_target'])}")
            continue
        flags = [p["status"]] + (["MAJOR"] if p["major_jump"] else [])
        left = f"; still affected by {', '.join(p['remaining_at_target'])}" if p["remaining_at_target"] else ""
        print(
            f"  {p['package']} {p['current']} -> {p['target']}  clears {len(p['clears'])}, "
            f"risk removed {p['risk_removed']:.1f} [{', '.join(flags)}]{left}"
        )

    s, m = r["stats"], r["meta"]
    print(
        f"\n{s['components']} components, {s['findings']} findings {s['by_band']}; "
        f"{s['with_assumptions']} with assumptions; {s['unevaluated_ranges']} unevaluated ranges; "
        f"{s['quarantined_records']} quarantined OSV records; skipped {m['skipped_components'] or 'none'}"
    )
    print(f"policy {m['scoring_version']}; EPSS score date {m['epss_score_date']}; '!' = KEV override")


def _users(a) -> int:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from .db import User, make_engine

    with Session(make_engine()) as session:
        if a.action == "list":
            for u in session.scalars(select(User).order_by(User.username)):
                print(f"{u.username}\t{u.role}")
            return 0
        if not (a.username and a.role):
            raise ValueError("usage: watch-dawgs users add <username> <analyst|approver|admin>")
        if session.scalar(select(User).where(User.username == a.username)):
            raise ValueError(f"user {a.username!r} already exists")
        session.add(User(username=a.username, role=a.role))
        session.commit()
    print(f"added {a.username} ({a.role})")
    return 0


def main(argv=None) -> int:
    load_dotenv()  # .env fills only variables the shell has not set
    p = argparse.ArgumentParser(prog="watch-dawgs", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    ing = sub.add_parser("ingest", help="download and snapshot a feed")
    ing.add_argument("source", choices=["kev", "epss", "osv", "nvd", "epss-history"])
    ing.add_argument("args", nargs="*", help="osv: ecosystems (default all); nvd: SBOM path")
    sc = sub.add_parser("scan", help="match an inventory and rank findings")
    _add_asset_args(sc)
    sc.add_argument("--policy", help="scoring policy TOML (default: bundled v1)")
    sc.add_argument("--json", dest="json_out", help="write the full report as JSON")
    sc.add_argument("--top", type=int, default=25)
    ev = sub.add_parser("eval", help="run an evaluation: matcher, sensitivity, retrieval, agent, claims or ml")
    ev.add_argument("what", choices=["matcher", "sensitivity", "retrieval", "agent", "claims", "ml"])
    ev.add_argument(
        "target",
        nargs="?",
        help="matcher: optional SBOM instead of a random sample; sensitivity: scan JSON; claims: labelled sheet",
    )
    ev.add_argument("--claims", help="agent: write every served claim and its cited text as a CSV review sheet")
    ev.add_argument("--ecosystems", nargs="+", choices=feeds.OSV_ECOSYSTEMS, help="default: all ingested")
    ev.add_argument("--sample", type=int, default=300, help="package versions per ecosystem")
    ev.add_argument("--seed", type=int, default=7)
    ev.add_argument("--delta", type=float, default=0.1)
    ev.add_argument("--horizon", type=int, choices=[30, 90], default=90, help="ml: KEV-addition window in days")
    ev.add_argument("--policy", help="scoring policy TOML (default: bundled v1)")
    ev.add_argument("--out", help="write the full result as JSON")
    ix = sub.add_parser("index", help="build the advisory retrieval corpus in Postgres (needs DATABASE_URL)")
    ix.add_argument("action", choices=["build"])
    ix.add_argument("--ecosystems", nargs="+", choices=feeds.OSV_ECOSYSTEMS, help="default: all ingested")
    ix.add_argument("--force", action="store_true", help="rebuild even if snapshots and model are unchanged")
    ix.add_argument("--limit", type=int, help="index only the first N records (smoke test)")
    us = sub.add_parser("users", help="manage API users (needs DATABASE_URL)")
    us.add_argument("action", choices=["add", "list"])
    us.add_argument("username", nargs="?")
    us.add_argument("role", nargs="?", choices=["analyst", "approver", "admin"])
    a = p.parse_args(argv)
    try:
        return {"ingest": _ingest, "scan": _scan, "eval": _eval, "users": _users, "index": _index}[a.cmd](a)
    except (feeds.FeedError, ValueError, OSError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
