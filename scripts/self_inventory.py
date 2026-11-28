"""Write Watch_Dawgs' own dependency inventory as a CSV that `watch-dawgs scan` accepts.

PyPI: every distribution installed in this environment; `runtime` if reachable from the project's own
dependencies, else `dev`. npm: apps/web/package-lock.json, with its `dev` flags.

    python scripts/self_inventory.py out/self-inventory.csv
"""

import csv
import json
import sys
from importlib import metadata
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]


def runtime_closure(root: str) -> set[str]:
    seen, todo = set(), [canonicalize_name(root)]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        try:
            requires = metadata.distribution(name).requires or []
        except metadata.PackageNotFoundError:
            continue
        for raw in requires:
            req = Requirement(raw)
            if req.marker is None or req.marker.evaluate({"extra": ""}):  # skip optional extras such as [dev]
                todo.append(canonicalize_name(req.name))
    return seen


def main(out: str) -> None:
    runtime = runtime_closure("watch-dawgs")
    rows = []
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if canonicalize_name(name) == "watch-dawgs":
            continue
        scope = "runtime" if canonicalize_name(name) in runtime else "dev"
        rows.append(("watch-dawgs", "watch-dawgs", name, dist.version, "pypi", scope))
    lock = json.loads((ROOT / "apps/web/package-lock.json").read_text(encoding="utf-8"))
    for path, pkg in lock.get("packages", {}).items():
        if path.startswith("node_modules/") and pkg.get("version"):
            name, scope = path.split("node_modules/")[-1], "dev" if pkg.get("dev") else "runtime"
            rows.append(("watch-dawgs", "watch-dawgs", name, pkg["version"], "npm", scope))
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["app", "owner_team", "package", "version", "ecosystem", "scope"])
        w.writerows(sorted(set(rows), key=lambda r: (r[4], r[2].lower())))
    print(f"{len(rows)} components -> {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "out/self-inventory.csv")
