import json
import zipfile

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from conftest import HashEmbedder, rec
from watch_dawgs import feeds
from watch_dawgs.db import Advisory, AdvisoryChunk
from watch_dawgs.evaluate import retrieval_eval
from watch_dawgs.retrieval import MAX_CHARS, build_corpus, chunk_record, rank_ids, rrf

# --- pure functions ---


def test_chunk_record_splits_sections_and_drops_references():
    r = {
        "summary": " SQL injection in Django QuerySet.order_by ",
        "details": "Intro paragraph.\n\n### Impact\nAttackers can inject SQL.\n\n## References\n- https://x\n\n"
        "### Patches ###\nUpgrade to 3.2.5.",
    }
    assert chunk_record(r) == [
        ("summary", "SQL injection in Django QuerySet.order_by"),
        ("details", "Intro paragraph."),
        ("details:impact", "Attackers can inject SQL."),
        ("details:patches", "Upgrade to 3.2.5."),
    ]


def test_long_sections_are_split_and_empty_records_give_nothing():
    chunks = chunk_record({"details": "x" * (MAX_CHARS * 2 + 5)})
    assert [len(t) for _, t in chunks] == [MAX_CHARS, MAX_CHARS, 5]
    assert chunk_record({"summary": "  ", "details": ""}) == []


@pytest.mark.parametrize(
    ("gpu", "providers", "expect"),
    [
        (True, ["CUDAExecutionProvider", "CPUExecutionProvider"], "cuda"),
        (True, ["CPUExecutionProvider"], "cpu"),  # CI and plain onnxruntime installs
        (False, ["CUDAExecutionProvider", "CPUExecutionProvider"], "cpu"),  # queries never go to the GPU
    ],
)
def test_embedder_uses_cuda_only_for_index_builds_with_cuda(monkeypatch, gpu, providers, expect):
    import types

    import fastembed
    import onnxruntime

    preloaded = []

    def fake_model(*_, cuda, **__):
        ep = ["CUDAExecutionProvider"] if cuda else ["CPUExecutionProvider"]
        return types.SimpleNamespace(model=types.SimpleNamespace(model=types.SimpleNamespace(get_providers=lambda: ep)))

    monkeypatch.setattr(onnxruntime, "get_available_providers", lambda: providers)
    monkeypatch.setattr(onnxruntime, "preload_dlls", lambda: preloaded.append(1), raising=False)
    monkeypatch.setattr(fastembed, "TextEmbedding", fake_model)
    from watch_dawgs.retrieval import FastEmbedder

    assert FastEmbedder(gpu=gpu).device == expect
    assert bool(preloaded) == (expect == "cuda")


def test_rrf_rewards_agreement_and_is_deterministic():
    assert rrf([[1, 2, 3], [3, 1, 4]]) == [1, 3, 2, 4]
    assert rrf([[5], [6]]) == [5, 6]  # equal score: lower id first


# --- against Postgres ---

RECORDS = [
    rec(
        "PYSEC-2021-1",
        "Django",
        [{"introduced": "0"}, {"fixed": "3.2.5"}],
        aliases=["CVE-2021-35042"],
        details="Django 3.1 and 3.2 allow QuerySet.order_by SQL injection if order_by is untrusted input.",
    ),
    rec(
        "GHSA-xpfp-f569-q3p2",
        "django",
        [{"introduced": "0"}, {"fixed": "3.2.5"}],
        aliases=["CVE-2021-35042"],
        summary="SQL injection in Django",
        database_specific={"cwe_ids": ["CWE-89"]},
        details="Django allows QuerySet.order_by SQL injection when order_by receives untrusted input.\n\n"
        "### Patches\nUpgrade to 3.2.5.",
    ),
    rec(
        "GHSA-8vj2-vxx3-667w",
        "PyYAML",
        [{"introduced": "0"}, {"fixed": "5.4"}],
        aliases=["CVE-2020-14343"],
        summary="Arbitrary code execution in PyYAML full_load",
        database_specific={"cwe_ids": ["CWE-20"]},
        details="PyYAML full_load processes untrusted YAML and lets attackers execute arbitrary code.",
    ),
    rec(
        "GHSA-g3rq-g295-4j3m",
        "jinja2",
        [{"introduced": "0"}, {"fixed": "2.11.3"}],
        aliases=["CVE-2020-28493"],
        summary="Regular expression denial of service in Jinja2 urlize",
        database_specific={"cwe_ids": ["CWE-1333"]},
        details="The urlize filter uses a regular expression that backtracks catastrophically on crafted input.",
    ),
    rec("MAL-2024-1", "evilpkg", [{"introduced": "0"}], details="This package was malicious."),
]


@pytest.fixture
def corpus(db_url, tmp_path, monkeypatch):
    monkeypatch.setenv("WATCH_DAWGS_DATA", str(tmp_path / "data"))
    src = tmp_path / "all.zip"
    with zipfile.ZipFile(src, "w") as zf:
        for r in RECORDS:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
    monkeypatch.setitem(feeds.URLS, "osv", src.as_uri())
    feeds.ingest_osv("PyPI")
    engine = create_engine(db_url)
    with Session(engine) as s:
        result = build_corpus(s, ["PyPI"], HashEmbedder(), force=True, progress=lambda _: None)
        s.commit()
        yield s, result
    engine.dispose()


def _advisories(session, ids):
    groups = dict(session.execute(select(AdvisoryChunk.id, AdvisoryChunk.advisory_id)).tuples().all())
    return list(dict.fromkeys(groups[i] for i in ids))


def test_build_groups_aliases_skips_malware_and_is_idempotent(corpus):
    s, result = corpus
    assert (result["status"], result["advisories"]) == ("built", 4)
    groups = dict(s.execute(select(Advisory.id, Advisory.vuln_group)).tuples().all())
    assert groups["PYSEC-2021-1"] == groups["GHSA-xpfp-f569-q3p2"] == "CVE-2021-35042"
    assert "MAL-2024-1" not in groups
    assert s.scalar(select(Advisory.packages).where(Advisory.id == "GHSA-8vj2-vxx3-667w")) == ["PyPI:pyyaml"]
    again = build_corpus(s, ["PyPI"], HashEmbedder(), progress=lambda _: None)
    assert again["status"] == "unchanged"


@pytest.mark.parametrize("mode", ["fts", "vector", "hybrid"])
def test_every_mode_finds_the_obvious_advisory(corpus, mode):
    s, _ = corpus
    ids = rank_ids(s, "YAML full_load arbitrary code execution", mode, 10, embedder=HashEmbedder())
    assert _advisories(s, ids)[0] == "GHSA-8vj2-vxx3-667w"


def test_filters_restrict_the_candidate_set(corpus):
    s, _ = corpus
    query = "untrusted input injection"
    ids = rank_ids(s, query, "hybrid", 10, embedder=HashEmbedder(), package="PyPI:jinja2")
    assert set(_advisories(s, ids)) <= {"GHSA-g3rq-g295-4j3m"}
    ids = rank_ids(s, query, "fts", 10, record_ids=["PYSEC-2021-1"])
    assert _advisories(s, ids) == ["PYSEC-2021-1"]
    no_summaries = rank_ids(s, "SQL injection in Django", "fts", 10, exclude_sections=("summary",))
    sections = set(s.scalars(select(AdvisoryChunk.section).where(AdvisoryChunk.id.in_(no_summaries))))
    assert sections and "summary" not in sections


def test_fts_uses_or_semantics(corpus):
    s, _ = corpus
    # "kangaroo" matches nothing; AND semantics would return no results at all
    assert rank_ids(s, "kangaroo urlize", "fts", 10)


def test_retrieval_eval_runs_on_a_tiny_corpus(corpus):
    s, _ = corpus
    result = retrieval_eval(s, HashEmbedder(), sample=10, seed=1)
    assert result["title_queries"] == 3  # GHSA records with a 4+ word summary and body text
    assert set(result["title_to_details"]) == {
        f"{m}/{sc}" for m in ("fts", "vector", "hybrid") for sc in ("corpus", "package")
    }
    assert result["title_to_details"]["fts/package"]["r@1"] == 1.0
    assert result["cwe_relevant_groups"]["CWE-89"] == 1
