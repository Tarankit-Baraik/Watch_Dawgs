"""Reads OSV advisories from the bulk dumps, indexes them by package, checks version ranges and groups
aliases (CVE, GHSA, PYSEC) that describe the same vulnerability."""

import json
import re
import zipfile
from collections import defaultdict
from dataclasses import dataclass

from .versions import VersionError, key_for


def normalize_name(ecosystem: str, name: str) -> str:
    """Canonical package name used as the index key."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    return name


class OsvIndex:
    """OSV records keyed by (ecosystem, normalized package name)."""

    def __init__(self) -> None:
        self._by_pkg: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.quarantined: list[dict] = []

    def add(self, record: dict, wanted: set | None = None) -> None:
        seen = set()
        for aff in record.get("affected") or []:
            pkg = aff.get("package") or {}
            eco = pkg.get("ecosystem", "")
            key = (eco, normalize_name(eco, pkg.get("name", "")))
            if key in seen or (wanted is not None and key not in wanted):
                continue
            seen.add(key)
            self._by_pkg[key].append(record)

    def records(self, ecosystem: str, name: str) -> list[dict]:
        return self._by_pkg.get((ecosystem, normalize_name(ecosystem, name)), [])

    def packages(self) -> list[tuple[str, str]]:
        return list(self._by_pkg)

    def by_id(self) -> dict[str, dict]:
        return {r["id"]: r for recs in self._by_pkg.values() for r in recs}

    @classmethod
    def from_zips(cls, paths, wanted: set | None = None) -> "OsvIndex":
        # shortcut: parses the whole dump per scan (npm adds ~30 s); use indexed Postgres lookups if latency matters.
        idx = cls()
        for path in paths:
            with zipfile.ZipFile(path) as zf:
                for member in zf.namelist():
                    if not member.endswith(".json"):
                        continue
                    try:
                        rec = json.loads(zf.read(member))
                        if not isinstance(rec, dict) or not isinstance(rec.get("id"), str):
                            raise ValueError("record has no string 'id'")
                        idx.add(rec, wanted)
                    except (ValueError, AttributeError, TypeError) as e:
                        idx.quarantined.append({"file": f"{path}!{member}", "reason": str(e)})
        return idx


@dataclass(frozen=True)
class Hit:
    record: dict
    match_type: str  # "range" | "versions_list"
    introduced: str | None
    fixed: str | None  # first fix above the scanned version; None = no known fix
    last_affected: str | None


@dataclass(frozen=True)
class Group:
    """One vulnerability, however many advisories (CVE, GHSA, PYSEC, ...) describe it."""

    key: str
    ids: tuple[str, ...]
    cves: tuple[str, ...]
    hits: tuple[Hit, ...]
    fixed: str | None
    match_type: str

    @property
    def record_ids(self) -> tuple[str, ...]:
        return tuple(h.record["id"] for h in self.hits)

    @property
    def summary(self) -> str:
        return next((h.record["summary"] for h in self.hits if h.record.get("summary")), "")


def _walk(v, events: list[dict], key):
    """OSV schema event walk. Returns (introduced, fixed, last_affected) if v is affected, else None."""
    parsed = []
    for event in events:
        ((kind, raw),) = event.items()
        if kind == "limit" and raw == "*":
            continue
        parsed.append((kind, raw, None if (kind == "introduced" and raw == "0") else key(raw)))
    parsed.sort(key=lambda t: (0,) if t[2] is None else (1, t[2]))

    vulnerable, introduced = False, None
    for kind, raw, k in parsed:
        if kind == "introduced" and (k is None or v >= k):
            vulnerable, introduced = True, raw
        elif kind == "fixed" and v >= k:
            vulnerable = False
        elif kind == "last_affected" and v > k:
            vulnerable = False
    limits = [k for kind, _, k in parsed if kind == "limit"]
    if vulnerable and limits and not any(v < k for k in limits):
        vulnerable = False
    if not vulnerable:
        return None
    for kind, raw, k in parsed:  # the event that closes the interval containing v
        if kind == "fixed" and v < k:
            return introduced, raw, None
        if kind == "last_affected" and v <= k:
            return introduced, None, raw
    return introduced, None, None


def _evaluate(record: dict, ecosystem: str, name: str, version: str) -> tuple[Hit | None, int]:
    if record.get("withdrawn"):
        return None, 0
    norm = normalize_name(ecosystem, name)
    best, unevaluated = None, 0
    for aff in record.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or normalize_name(ecosystem, pkg.get("name", "")) != norm:
            continue
        if version in (aff.get("versions") or []):
            best = best or Hit(record, "versions_list", None, None, None)
        for rng in aff.get("ranges") or []:
            key = key_for(ecosystem, rng.get("type"))
            if key is None:
                continue
            try:
                res = _walk(key(version), rng.get("events") or [], key)
            except (VersionError, ValueError):
                unevaluated += 1
                continue
            if res and (best is None or best.match_type == "versions_list"):
                best = Hit(record, "range", *res)  # a range hit carries fix data; prefer it
    return best, unevaluated


def match(index: OsvIndex, ecosystem: str, name: str, version: str) -> tuple[list[Group], int]:
    """Vulnerability groups affecting name@version, plus the count of ranges that could not be evaluated."""
    hits, unevaluated = [], 0
    for rec in index.records(ecosystem, name):
        hit, n = _evaluate(rec, ecosystem, name, version)
        unevaluated += n
        if hit:
            hits.append(hit)
    return group_hits(hits, key_for(ecosystem)), unevaluated


def alias_buckets(items: list, record_of) -> list[list]:
    """Union-find over OSV ids and aliases: items whose records describe the same vulnerability."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for item in items:
        rec = record_of(item)
        root = find(rec["id"])
        for alias in rec.get("aliases") or []:
            parent[find(alias)] = root

    buckets: dict[str, list] = defaultdict(list)
    for item in items:
        buckets[find(record_of(item)["id"])].append(item)
    return list(buckets.values())


def group_ids(records: list[dict]) -> tuple[str, list[str], list[str]]:
    """(group key, all ids, CVE ids). The key is the lowest CVE, else the lowest advisory id."""
    ids = sorted({r["id"] for r in records} | {a for r in records for a in r.get("aliases") or []})
    cves = [i for i in ids if i.startswith("CVE-")]
    return (cves[0] if cves else min(r["id"] for r in records)), ids, cves


def group_hits(hits: list[Hit], version_key) -> list[Group]:
    groups = []
    for hs in alias_buckets(hits, lambda h: h.record):
        key, ids, cves = group_ids([h.record for h in hs])
        fixes = [h.fixed for h in hs if h.fixed]
        groups.append(
            Group(
                key=key,
                ids=tuple(ids),
                cves=tuple(cves),
                hits=tuple(hs),
                fixed=max(fixes, key=version_key) if fixes else None,
                match_type="range" if any(h.match_type == "range" for h in hs) else "versions_list",
            )
        )
    return sorted(groups, key=lambda g: g.key)


def range_versions(record: dict, ecosystem: str, name: str) -> list[str]:
    """Every version a record's ranges name for this package (introduced/fixed/last_affected/limit)."""
    norm = normalize_name(ecosystem, name)
    return sorted(
        {
            v
            for aff in record.get("affected") or []
            if (aff.get("package") or {}).get("ecosystem") == ecosystem
            and normalize_name(ecosystem, (aff.get("package") or {}).get("name", "")) == norm
            for rng in aff.get("ranges") or []
            if rng.get("type") != "GIT"
            for event in rng.get("events") or []
            for v in event.values()
            if isinstance(v, str) and v not in ("0", "*")
        }
    )


def severity_inputs(group: Group) -> tuple[list[str], list[str]]:
    """CVSS v3 vectors and GHSA severity labels carried by the group's OSV records."""
    vectors = [
        s["score"]
        for h in group.hits
        for s in h.record.get("severity") or []
        if s.get("type") == "CVSS_V3" and isinstance(s.get("score"), str)
    ]
    labels = [(h.record.get("database_specific") or {}).get("severity") for h in group.hits]
    return vectors, [label for label in labels if isinstance(label, str)]
