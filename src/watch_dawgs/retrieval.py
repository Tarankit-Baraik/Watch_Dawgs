"""Search over advisory text. OSV advisories are split into sections and stored in Postgres, where they can
be searched by full text, by vector similarity (pgvector) or by both, fused with RRF.

Exact identifiers never go through embeddings: callers filter by advisory ID or package first.
"""

import json
import re
import zipfile
from collections import defaultdict

from sqlalchemy import Text, cast, delete, func, insert, select
from sqlalchemy.orm import Session

from . import feeds
from .db import Advisory, AdvisoryChunk, CorpusBuild
from .osv import alias_buckets, group_ids, normalize_name

# Apache-2.0, 384 dimensions, 6 layers. Chosen over BAAI/bge-small-en-v1.5 for CPU throughput on the
# development laptop: 58 vs 21 chunks/s single-process (worker processes ran out of memory).
EMBED_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
MAX_CHARS = 1000  # ~256 tokens, the model's input length
SKIP_SECTIONS = {"references", "credits", "credit"}
RRF_K = 60
MODES = ("fts", "vector", "hybrid")
_HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", re.M)


class FastEmbedder:
    name = EMBED_MODEL

    def __init__(self, gpu: bool = False) -> None:
        """gpu=True (index build only) uses CUDA when onnxruntime-gpu is installed, else CPU. Queries stay on CPU:
        one short text per call, where CUDA start-up costs more than it saves. Both run fp32, so vectors match."""
        import onnxruntime as ort
        from fastembed import TextEmbedding  # heavy import; only needed when embedding

        cuda = gpu and "CUDAExecutionProvider" in ort.get_available_providers()
        if cuda:
            ort.preload_dlls()  # CUDA/cuDNN DLLs from the nvidia-* wheels of onnxruntime-gpu[cuda,cudnn]
        self._model = TextEmbedding(EMBED_MODEL, cache_dir=str(feeds.data_dir() / "models"), cuda=cuda)
        session = getattr(getattr(self._model, "model", None), "model", None)  # fastembed internals; may move
        providers = session.get_providers() if session is not None else []
        self.device = "cuda" if "CUDAExecutionProvider" in providers else "cpu"

    def passages(self, texts: list[str]) -> list:
        return list(self._model.passage_embed(texts, batch_size=64))  # numpy rows: 4 bytes per value

    def query(self, text: str) -> list[float]:
        return next(iter(self._model.query_embed(text))).tolist()


def chunk_record(rec: dict) -> list[tuple[str, str]]:
    """(section, text) chunks: the summary, then details split at markdown headings."""
    out = []
    if summary := (rec.get("summary") or "").strip():
        out.append(("summary", summary))
    details = (rec.get("details") or "").strip()
    marks = [(m.start(), m.end(), m.group(1).strip().lower()) for m in _HEADING.finditer(details)]
    spans = [("details", 0, marks[0][0] if marks else len(details))]
    for i, (_, end, title) in enumerate(marks):
        spans.append((f"details:{title[:80]}", end, marks[i + 1][0] if i + 1 < len(marks) else len(details)))
    for section, a, b in spans:
        if section.split(":", 1)[-1] in SKIP_SECTIONS:
            continue
        body = details[a:b].strip()
        # shortcut: fixed-size split can cut mid-sentence; split on sentences if long sections matter.
        out += [(section, body[i : i + MAX_CHARS]) for i in range(0, len(body), MAX_CHARS)]
    return out


def _snapshot_records(ecosystems) -> tuple[dict[str, str], list[dict]]:
    snapshots, records, seen = {}, [], set()
    for eco in ecosystems:
        run = feeds.current(f"osv:{eco}")
        snapshots[eco] = run["sha256"]
        with zipfile.ZipFile(feeds.data_dir() / run["path"]) as zf:
            for name in zf.namelist():
                if not name.endswith(".json") or name.startswith("MAL-"):  # malware reports, not advisories
                    continue
                try:
                    rec = json.loads(zf.read(name))
                except ValueError:
                    continue  # the matcher reports malformed records; retrieval just skips them
                if isinstance(rec, dict) and isinstance(rec.get("id"), str) and not rec.get("withdrawn"):
                    if rec["id"] not in seen:  # multi-ecosystem advisories appear in several dumps
                        seen.add(rec["id"])
                        records.append(rec | {"_snapshot": run["sha256"], "_ecosystem": eco})
    return snapshots, records


def build_corpus(session: Session, ecosystems, embedder, *, force=False, limit=None, batch=512, progress=print):
    """Rebuild advisories and chunks from the current OSV snapshots in one transaction (caller commits)."""
    snapshots, records = _snapshot_records(ecosystems)
    if limit:
        records = records[:limit]
    last = session.scalar(select(CorpusBuild).order_by(CorpusBuild.id.desc()).limit(1))
    if last and not force and not limit and last.snapshots == snapshots and last.embed_model == embedder.name:
        return {"status": "unchanged", "advisories": last.advisories, "chunks": last.chunks}

    keys = {}
    for bucket in alias_buckets(records, lambda r: r):
        key = group_ids(bucket)[0]
        keys.update({r["id"]: key for r in bucket})
    session.execute(delete(AdvisoryChunk))
    session.execute(delete(Advisory))
    advisories, chunks = [], []
    for rec in records:
        packages = sorted(
            {
                f"{p['ecosystem']}:{normalize_name(p['ecosystem'], p['name'])}"
                for a in rec.get("affected") or []
                if (p := a.get("package") or {}).get("ecosystem") in snapshots and p.get("name")
            }
        )
        base = {"vuln_group": keys[rec["id"]], "ecosystem": rec["_ecosystem"]}
        advisories.append(
            base
            | {
                "id": rec["id"],
                "packages": packages,
                "aliases": rec.get("aliases") or [],
                "cwes": (rec.get("database_specific") or {}).get("cwe_ids") or [],
                "summary": (rec.get("summary") or "")[:2000],
                "published": rec.get("published"),
                "modified": rec.get("modified"),
                "references": [r["url"] for r in rec.get("references") or [] if isinstance(r.get("url"), str)],
                "snapshot_sha256": rec["_snapshot"],
            }
        )
        chunks += [
            base | {"advisory_id": rec["id"], "packages": packages, "section": s, "text": t}
            for s, t in chunk_record(rec)
        ]
    session.execute(insert(Advisory), advisories)
    order = sorted(range(len(chunks)), key=lambda i: len(chunks[i]["text"]))  # similar lengths: little padding
    for start in range(0, len(order), batch):
        idx = order[start : start + batch]
        for i, vec in zip(idx, embedder.passages([chunks[i]["text"] for i in idx]), strict=True):
            chunks[i]["embedding"] = vec
        progress(f"  embedded {min(start + batch, len(chunks))}/{len(chunks)} chunks")
    for i in range(0, len(chunks), batch):  # insert in record order so chunk ids follow section order
        session.execute(insert(AdvisoryChunk), chunks[i : i + batch])
    session.add(
        CorpusBuild(snapshots=snapshots, embed_model=embedder.name, advisories=len(advisories), chunks=len(chunks))
    )
    return {"status": "built", "advisories": len(advisories), "chunks": len(chunks), "snapshots": snapshots}


def _scope(stmt, *, record_ids=None, package=None, exclude_sections=()):
    if record_ids is not None:
        stmt = stmt.where(AdvisoryChunk.advisory_id.in_(record_ids))
    if package:
        stmt = stmt.where(AdvisoryChunk.packages.contains([package]))
    if exclude_sections:
        stmt = stmt.where(AdvisoryChunk.section.not_in(exclude_sections))
    return stmt


def search_fts(session: Session, query: str, limit: int, **scope) -> list[int]:
    """Postgres full-text search with OR semantics (any query term), ranked by ts_rank_cd."""
    tsq = func.to_tsquery("english", func.replace(cast(func.plainto_tsquery("english", query), Text), "&", "|"))
    stmt = select(AdvisoryChunk.id).where(AdvisoryChunk.tsv.op("@@")(tsq))
    stmt = stmt.order_by(func.ts_rank_cd(AdvisoryChunk.tsv, tsq).desc(), AdvisoryChunk.id).limit(limit)
    return list(session.scalars(_scope(stmt, **scope)))


def search_vector(session: Session, vector: list[float], limit: int, **scope) -> list[int]:
    """Exact cosine-distance search over chunk embeddings."""
    stmt = select(AdvisoryChunk.id).order_by(AdvisoryChunk.embedding.op("<=>")(vector), AdvisoryChunk.id).limit(limit)
    return list(session.scalars(_scope(stmt, **scope)))


def rrf(rankings: list[list[int]], k: int = RRF_K) -> list[int]:
    """Reciprocal rank fusion: sum of 1 / (k + rank) across rankings."""
    scores: dict[int, float] = defaultdict(float)
    for ranking in rankings:
        for rank, item in enumerate(ranking, 1):
            scores[item] += 1 / (k + rank)
    return sorted(scores, key=lambda i: (-scores[i], i))


def rank_ids(session: Session, query: str, mode: str, limit: int, embedder=None, query_vector=None, **scope):
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    rankings = []
    if mode in ("fts", "hybrid"):
        rankings.append(search_fts(session, query, limit, **scope))
    if mode in ("vector", "hybrid"):
        vec = query_vector if query_vector is not None else embedder.query(query)
        rankings.append(search_vector(session, vec, limit, **scope))
    return rrf(rankings)[:limit] if len(rankings) > 1 else rankings[0]
