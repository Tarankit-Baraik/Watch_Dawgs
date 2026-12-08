"""Reads uploaded inventories (CycloneDX JSON, SPDX 2.x JSON or CSV) and package URLs into Components.
Uploads are untrusted, so this module enforces size limits and validates every field."""

import csv
import io
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

MAX_BYTES = 20 * 1024 * 1024
MAX_COMPONENTS = 50_000
PURL_TYPES = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go"}
_PURL_TYPE_OF = {v: k for k, v in PURL_TYPES.items()}
_CSV_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go", "golang": "Go"}
_CDX_SCOPES = {"required": "runtime", "optional": "dev", "excluded": "dev"}
_CSV_REQUIRED = {"app", "owner_team", "package", "version", "ecosystem", "scope"}
EXPOSURES = ("internet", "internal", "isolated")


class SbomError(ValueError):
    """Inventory file or entry is invalid."""


@dataclass(frozen=True)
class Component:
    app: str
    ecosystem: str  # OSV ecosystem name
    name: str  # OSV package name (Maven: group:artifact)
    version: str
    purl: str
    scope: str | None  # "runtime" | "dev" | None = unknown
    owner_team: str | None = None
    criticality: float | None = None
    exposure: str | None = None


def parse_purl(purl: str) -> tuple[str, str, str | None] | None:
    """(ecosystem, name, version) for a supported purl; None for an unsupported package type."""
    if not purl.startswith("pkg:"):
        raise SbomError(f"not a purl: {purl!r}")
    body = purl[4:].split("#", 1)[0].split("?", 1)[0].strip("/")
    ptype, _, rest = body.partition("/")
    eco = PURL_TYPES.get(ptype.lower())
    if eco is None:
        return None
    version = None
    at = rest.rfind("@")
    if at > rest.rfind("/"):  # an '@' after the last '/' separates the version
        rest, version = rest[:at], unquote(rest[at + 1 :])
    parts = [unquote(p) for p in rest.split("/") if p]
    if eco == "Maven":
        if len(parts) != 2:
            raise SbomError(f"Maven purl needs namespace/name: {purl!r}")
        name = ":".join(parts)
    elif eco == "PyPI":
        if len(parts) != 1:
            raise SbomError(f"PyPI purl has no namespace: {purl!r}")
        name = parts[0]
    else:
        if not parts:
            raise SbomError(f"purl has no name: {purl!r}")
        name = "/".join(parts)
    return eco, name, version or None


def _check_asset(criticality, exposure, where: str = "asset") -> None:
    if criticality is not None and not 0.5 <= criticality <= 1.0:
        raise SbomError(f"{where}: criticality must be within [0.5, 1.0], got {criticality}")
    if exposure is not None and exposure not in EXPOSURES:
        raise SbomError(f"{where}: exposure must be one of {EXPOSURES}, got {exposure!r}")


def load_components(path, *, app=None, owner_team=None, criticality=None, exposure=None):
    """Return (components, skipped-counts). Raises SbomError on an invalid file."""
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_BYTES:
        raise SbomError(f"file too large: {size} bytes (limit {MAX_BYTES})")
    return parse_inventory(
        p.read_bytes(), p.name, app=app, owner_team=owner_team, criticality=criticality, exposure=exposure
    )


def parse_inventory(data: bytes, filename: str, *, app=None, owner_team=None, criticality=None, exposure=None):
    """Parse CSV (by .csv name), CycloneDX JSON or SPDX 2.x JSON bytes into (components, skipped-counts)."""
    if len(data) > MAX_BYTES:
        raise SbomError(f"inventory too large: {len(data)} bytes (limit {MAX_BYTES})")
    _check_asset(criticality, exposure)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise SbomError("inventory is not UTF-8 text") from e
    stem = filename.split(".", 1)[0] or "inventory"
    if filename.lower().endswith(".csv"):
        return _from_csv(text, stem, owner_team, criticality, exposure)
    return _from_json(text, stem, app, owner_team, criticality, exposure)


def _from_json(text: str, stem: str, app, owner_team, criticality, exposure):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise SbomError(f"invalid JSON: {e}") from e
    if not isinstance(doc, dict):
        raise SbomError("not a CycloneDX or SPDX JSON document")
    if doc.get("bomFormat") == "CycloneDX":
        app = app or ((doc.get("metadata") or {}).get("component") or {}).get("name") or stem
        entries = _cyclonedx_entries(doc)
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-2."):
        app = app or doc.get("name") or stem
        entries = _spdx_entries(doc)
    else:
        raise SbomError("not a CycloneDX JSON document (bomFormat 'CycloneDX') or an SPDX 2.x JSON document")

    out, skipped, seen = [], Counter(), set()
    for visited, entry in enumerate(entries, start=1):
        if visited > MAX_COMPONENTS:
            raise SbomError(f"too many components (limit {MAX_COMPONENTS})")
        if entry is None:
            skipped["malformed"] += 1
            continue
        purl, version, scope = entry
        if not isinstance(purl, str) or not purl:
            skipped["no_purl"] += 1
            continue
        try:
            parsed = parse_purl(purl)
        except SbomError:
            skipped["bad_purl"] += 1
            continue
        if parsed is None:
            skipped["unsupported_ecosystem"] += 1
            continue
        eco, name, purl_version = parsed
        version = purl_version or version
        if not isinstance(version, str) or not version:
            skipped["no_version"] += 1
            continue
        if (eco, name, version) in seen:
            continue
        seen.add((eco, name, version))
        out.append(Component(app, eco, name, version, purl, scope, owner_team, criticality, exposure))
    return out, dict(skipped)


def _cyclonedx_entries(doc: dict):
    """(purl, version, scope) per component, nested components included; None for a malformed entry."""
    stack = list(reversed(doc.get("components") or []))
    while stack:
        c = stack.pop()
        if not isinstance(c, dict):
            yield None
            continue
        stack.extend(reversed(c.get("components") or []))
        yield c.get("purl"), c.get("version"), _CDX_SCOPES.get(c.get("scope"))


def _spdx_entries(doc: dict):
    """(purl, version, scope) per SPDX package. SPDX has no scope field, so scope is unknown (scored as runtime)."""
    for p in doc.get("packages") or []:
        if not isinstance(p, dict):
            yield None
            continue
        refs = p.get("externalRefs") or []
        purls = [r.get("referenceLocator") for r in refs if isinstance(r, dict) and r.get("referenceType") == "purl"]
        yield (purls[0] if purls else None), p.get("versionInfo"), None


def _from_csv(text: str, stem: str, owner_team, criticality, exposure):
    out = []
    with io.StringIO(text, newline="") as f:
        reader = csv.DictReader(f)
        missing = _CSV_REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise SbomError(f"CSV missing columns: {sorted(missing)}")
        for line, row in enumerate(reader, start=2):
            if line > MAX_COMPONENTS + 1:
                raise SbomError(f"too many rows (limit {MAX_COMPONENTS})")
            where = f"line {line}"
            eco = _CSV_ECOSYSTEMS.get((row["ecosystem"] or "").strip().lower())
            if eco is None:
                raise SbomError(f"{where}: unsupported ecosystem {row['ecosystem']!r}")
            scope = (row["scope"] or "").strip().lower() or None
            if scope not in (None, "runtime", "dev"):
                raise SbomError(f"{where}: scope must be 'runtime', 'dev' or empty")
            try:
                crit = float(row["criticality"]) if (row.get("criticality") or "").strip() else criticality
            except ValueError as e:
                raise SbomError(f"{where}: criticality is not a number") from e
            exp = (row.get("exposure") or "").strip().lower() or exposure
            _check_asset(crit, exp, where)
            name, version = (row["package"] or "").strip(), (row["version"] or "").strip()
            if not name or not version:
                raise SbomError(f"{where}: package and version are required")
            if eco == "Maven" and name.count(":") != 1:
                raise SbomError(f"{where}: Maven package must be group:artifact")
            purl_name = name.replace(":", "/") if eco == "Maven" else name
            out.append(
                Component(
                    (row["app"] or "").strip() or stem,
                    eco,
                    name,
                    version,
                    f"pkg:{_PURL_TYPE_OF[eco]}/{purl_name}@{version}",
                    scope,
                    (row["owner_team"] or "").strip() or owner_team,
                    crit,
                    exp,
                )
            )
    return out, {}
