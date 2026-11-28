from watch_dawgs.osv import OsvIndex


def rec(id, name, events, eco="PyPI", aliases=(), versions=None, rtype="ECOSYSTEM", **extra):
    """Minimal OSV record with one affected package and one range."""
    aff = {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": rtype, "events": events}]}
    if versions is not None:
        aff["versions"] = versions
    return {"id": id, "aliases": list(aliases), "affected": [aff], **extra}


def index(*records):
    idx = OsvIndex()
    for r in records:
        idx.add(r)
    return idx
