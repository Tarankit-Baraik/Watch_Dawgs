import math
import os
import re
import zlib
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text

from watch_dawgs.osv import OsvIndex

ROOT = Path(__file__).resolve().parents[1]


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


class HashEmbedder:
    """Deterministic bag-of-words embedder: tests the retrieval plumbing without downloading a model."""

    name = "test-hash-384"

    def _vec(self, text):
        v = [0.0] * 384
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            v[zlib.crc32(word.encode()) % 384] += 1.0
        norm = math.sqrt(sum(x * x for x in v))
        return [x / norm for x in v] if norm else [1.0] + [0.0] * 383

    def passages(self, texts):
        return [self._vec(t) for t in texts]

    def query(self, text):
        return self._vec(text)


@pytest.fixture(scope="session")
def db_url():
    """Fresh schema in TEST_DATABASE_URL, migrated to head. Skips without it."""
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("set TEST_DATABASE_URL (a database whose name ends in _test) to run DB tests")
    if not (make_url(url).database or "").endswith("_test"):
        pytest.fail("refusing to reset a database whose name does not end in _test")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    engine.dispose()
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    return url
