"""End-to-end API tests against a real Postgres (TEST_DATABASE_URL), with tiny local feed fixtures."""

import gzip
import json
import threading
import time
import uuid
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from conftest import rec
from watch_dawgs import feeds
from watch_dawgs.api import create_app
from watch_dawgs.db import User
from watch_dawgs.sbom import MAX_BYTES
from watch_dawgs.workflow import WorkflowError, create_ticket, reopen_expired, scan_upload

LOG4J = "org.apache.logging.log4j:log4j-core"


@pytest.fixture
def feeds_dir(tmp_path, monkeypatch):
    """Minimal OSV (Maven), KEV and EPSS snapshots ingested through the real feed code."""
    monkeypatch.setenv("WATCH_DAWGS_DATA", str(tmp_path / "data"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)  # tests never call Gemini
    osv = tmp_path / "all.zip"
    with zipfile.ZipFile(osv, "w") as zf:
        for r in [
            rec(
                "GHSA-jfh8-c2jp-5v3q",
                LOG4J,
                [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}],
                eco="Maven",
                aliases=["CVE-2021-44228"],
                summary="Remote code injection in Log4j",
                details=(
                    "JNDI features in configuration, log messages and parameters do not protect against "
                    "attacker-controlled LDAP endpoints.\n\n### Patches\nUpgrade to 2.15.0.\n\n"
                    "### References\n- https://logging.apache.org/log4j/2.x/security.html"
                ),
            ),
            rec(
                "GHSA-7rjr-3q55-vv33",
                LOG4J,
                [{"introduced": "2.0-beta9"}, {"fixed": "2.16.0"}],
                eco="Maven",
                aliases=["CVE-2021-45046"],
            ),
            rec(
                "GHSA-p6xc-xr62-6r2g",
                LOG4J,
                [{"introduced": "2.16.0"}, {"fixed": "2.17.0"}],
                eco="Maven",
                aliases=["CVE-2021-45105"],
            ),
        ]:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}))
    epss = tmp_path / "epss.csv.gz"
    with gzip.open(epss, "wt") as f:
        f.write(
            "#model_version:test,score_date:2026-11-27T00:00:00Z\ncve,epss,percentile\n"
            "CVE-2021-44228,0.94,0.99\nCVE-2021-45046,0.9,0.99\nCVE-2021-45105,0.6,0.98\n"
        )
    for key, path in (("osv", osv), ("kev", kev), ("epss", epss)):
        monkeypatch.setitem(feeds.URLS, key, path.as_uri())
    feeds.ingest_osv("Maven")
    feeds.ingest_kev()
    feeds.ingest_epss()


@pytest.fixture
def api(db_url, feeds_dir):
    with TestClient(create_app(db_url)) as client:
        yield client


@pytest.fixture
def users(db_url):
    tag = uuid.uuid4().hex[:8]
    names = {role: f"{role}-{tag}" for role in ("analyst", "approver")}
    engine = create_engine(db_url)
    with Session(engine) as s:
        s.add_all([User(username=n, role=r) for r, n in names.items()])
        s.commit()
    engine.dispose()
    return names


def sbom(version):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"purl": f"pkg:maven/org.apache.logging.log4j/log4j-core@{version}", "scope": "required"}],
    }
    return json.dumps(doc).encode()


def upload(api, actor, version, app, **params):
    return api.post(
        "/api/v1/sboms",
        content=sbom(version),
        params={"app": app, **params},
        headers={"Content-Type": "application/json", "X-Actor": actor},
    )


def move(api, actor, ticket_id, to, **body):
    return api.post(f"/api/v1/tickets/{ticket_id}/transition", json={"to": to, **body}, headers={"X-Actor": actor})


def test_upload_to_verified_ticket(api, users, db_url):
    analyst, approver = users["analyst"], users["approver"]
    app = f"shop-{uuid.uuid4().hex[:6]}"

    r = upload(api, analyst, "2.14.1", app, exposure="internet", criticality=1.0, team="core")
    assert r.status_code == 201, r.text
    scan = r.json()
    assert (scan["new"], scan["resolved"]) == (2, 0)
    asset_id = scan["asset_id"]

    page = api.get("/api/v1/findings", params={"asset_id": asset_id, "priority": "P0"}).json()
    assert [f["vuln_group"] for f in page["items"]] == ["CVE-2021-44228"]
    hits = api.get("/api/v1/findings", params={"asset_id": asset_id, "search": "LOG4J-CORE", "sort": "risk_asc"}).json()
    assert hits["total"] == 2 and hits["items"][0]["risk"] <= hits["items"][1]["risk"]
    assert api.get("/api/v1/findings", params={"asset_id": asset_id, "search": "no-such-pkg"}).json()["total"] == 0
    # fixtures carry no CVSS: 45046 uses the default 5.0 -> 0.35*0.5 + 0.65*sqrt(0.9) = 79.16 (P1)
    all_open = api.get("/api/v1/findings", params={"asset_id": asset_id}).json()
    assert [(f["vuln_group"], f["band"], f["risk"]) for f in all_open["items"]] == [
        ("CVE-2021-44228", "P0", 82.5),  # KEV: 0.35*0.5 + 0.65*1.0
        ("CVE-2021-45046", "P1", 79.16),
    ]
    detail = api.get(f"/api/v1/findings/{page['items'][0]['id']}").json()
    assert detail["score"]["override"] is True and detail["kev"]["date_added"] == "2021-12-10"

    (plan,) = api.get(f"/api/v1/plans/{asset_id}").json()["plans"]
    assert plan["target"] == "2.17.0" and len(plan["finding_ids"]) == 2  # 2.16.0 re-verified and bumped

    t = api.post("/api/v1/tickets", json={"finding_ids": plan["finding_ids"]}, headers={"X-Actor": analyst})
    assert t.status_code == 201, t.text
    ticket = t.json()
    assert ticket["state"] == "OPEN" and ticket["band"] == "P0"
    assert ticket["next_states"] == ["FALSE_POSITIVE", "NOT_APPLICABLE", "TRIAGED"]
    due = datetime.fromisoformat(ticket["due_at"]) - datetime.fromisoformat(ticket["created_at"])
    assert due == timedelta(days=7)
    dup = api.post("/api/v1/tickets", json={"finding_ids": plan["finding_ids"]}, headers={"X-Actor": analyst})
    assert dup.json()["error"]["code"] == "already_ticketed"

    tid = ticket["id"]
    assert move(api, analyst, tid, "TRIAGED").status_code == 200
    assert move(api, analyst, tid, "PROPOSED").status_code == 200
    assert move(api, analyst, tid, "APPROVED").json()["error"]["code"] == "role_required"
    assert move(api, approver, tid, "APPROVED").status_code == 200
    assert move(api, analyst, tid, "IN_PROGRESS").status_code == 200
    assert move(api, analyst, tid, "FIXED").status_code == 200
    blocked = move(api, analyst, tid, "VERIFIED")
    assert (blocked.status_code, blocked.json()["error"]["code"]) == (409, "not_verified")

    rescan = upload(api, analyst, "2.17.0", app).json()
    assert (rescan["new"], rescan["resolved"]) == (0, 2)
    done = move(api, analyst, tid, "VERIFIED")
    assert done.status_code == 200 and done.json()["state"] == "VERIFIED"
    assert [e["to_state"] for e in done.json()["events"]] == [
        "OPEN",
        "TRIAGED",
        "PROPOSED",
        "APPROVED",
        "IN_PROGRESS",
        "FIXED",
        "VERIFIED",
    ]
    assert move(api, analyst, tid, "OPEN").status_code == 409

    audit = api.get("/api/v1/audit", params={"entity": "ticket", "entity_id": tid}).json()
    assert len(audit) == 7 and {a["actor"] for a in audit} == {analyst, approver}
    mine = api.get(
        "/api/v1/audit", params={"entity": "ticket", "entity_id": tid, "actor": approver, "order": "asc"}
    ).json()
    assert [a["detail"]["to"] for a in mine] == ["APPROVED"]
    created = api.get("/api/v1/audit", params={"entity_id": tid, "action": "ticket.created"}).json()
    assert {a["action"] for a in created} == {"ticket.created"}
    assert {u["username"]: u["role"] for u in api.get("/api/v1/users").json()}[approver] == "approver"

    engine = create_engine(db_url)
    with pytest.raises(DBAPIError, match="append-only"), engine.begin() as conn:
        conn.execute(text("UPDATE audit_log SET actor = 'tampered'"))
    engine.dispose()


def test_accepted_risk_needs_second_person_and_expires(api, users, db_url):
    analyst, approver = users["analyst"], users["approver"]
    scan = upload(api, analyst, "2.14.1", f"svc-{uuid.uuid4().hex[:6]}").json()
    ids = [f["id"] for f in api.get("/api/v1/findings", params={"asset_id": scan["asset_id"]}).json()["items"]]
    mine = api.post("/api/v1/tickets", json={"finding_ids": ids[:1]}, headers={"X-Actor": approver}).json()["id"]
    theirs = api.post("/api/v1/tickets", json={"finding_ids": ids[1:]}, headers={"X-Actor": analyst}).json()["id"]
    expiry = datetime.now(UTC) + timedelta(days=30)
    accept = {"reason": "WAF rule blocks the JNDI lookup path", "expires_at": expiry.isoformat()}
    for tid in (mine, theirs):
        assert move(api, analyst, tid, "TRIAGED").status_code == 200

    assert move(api, approver, mine, "ACCEPTED_RISK", **accept).json()["error"]["code"] == "self_approval"
    assert move(api, analyst, theirs, "ACCEPTED_RISK", **accept).json()["error"]["code"] == "role_required"
    assert move(api, approver, theirs, "ACCEPTED_RISK").json()["error"]["code"] == "reason_required"
    accepted = move(api, approver, theirs, "ACCEPTED_RISK", **accept)
    assert accepted.status_code == 200 and accepted.json()["overdue"] is False

    engine = create_engine(db_url)  # jump past the expiry instead of waiting 30 days
    with Session(engine) as s:
        assert reopen_expired(s, expiry + timedelta(seconds=1)) >= 1
        s.commit()
    engine.dispose()
    reopened = api.get(f"/api/v1/tickets/{theirs}").json()
    assert reopened["state"] == "OPEN" and reopened["expires_at"] is None
    assert reopened["events"][-1] | {"at": None} == {
        "from_state": "ACCEPTED_RISK",
        "to_state": "OPEN",
        "actor": "system",
        "at": None,
        "reason": "accepted risk expired",
    }


def test_concurrent_tickets_cannot_share_a_finding(api, users, db_url):
    """Two people ticket the same finding at once: the second waits for the first, then is refused."""
    scan = upload(api, users["analyst"], "2.14.1", f"race-{uuid.uuid4().hex[:6]}").json()
    fid = api.get("/api/v1/findings", params={"asset_id": scan["asset_id"]}).json()["items"][0]["id"]
    engine = create_engine(db_url)
    me = select(User).where(User.username == users["analyst"])
    now, outcome = datetime.now(UTC), {}

    def second_request():
        with Session(engine) as s:
            try:
                create_ticket(s, s.scalar(me), [fid], None, now)
                outcome["code"] = "created"
            except WorkflowError as e:
                outcome["code"] = e.code

    with Session(engine) as first:
        create_ticket(first, first.scalar(me), [fid], None, now)  # holds the finding's row lock until commit
        other = threading.Thread(target=second_request)
        other.start()
        time.sleep(0.5)
        assert other.is_alive(), "the second request should wait for the first one's lock"
        first.commit()
    other.join(10)
    engine.dispose()
    assert outcome == {"code": "already_ticketed"}


def test_spdx_upload(api, users):
    doc = {
        "spdxVersion": "SPDX-2.3",
        "name": f"spdx-{uuid.uuid4().hex[:6]}",
        "packages": [
            {
                "name": "log4j-core",
                "versionInfo": "2.14.1",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    }
                ],
            }
        ],
    }
    r = api.post(
        "/api/v1/sboms",
        content=json.dumps(doc).encode(),
        headers={"Content-Type": "application/json", "X-Actor": users["analyst"]},
    )
    assert r.status_code == 201, r.text
    assert r.json()["asset"] == doc["name"] and r.json()["new"] >= 1


def test_concurrent_uploads_of_one_app_take_turns(api, users, db_url):
    """Two uploads of a new application at once: the second waits for the first, then reconciles against it."""
    app = f"race-up-{uuid.uuid4().hex[:6]}"
    engine = create_engine(db_url)
    me = select(User).where(User.username == users["analyst"])
    outcome = {}

    def second_upload():
        with Session(engine) as s:
            try:
                outcome["result"] = scan_upload(s, s.scalar(me), sbom("2.15.0"), "bom.json", app=app)
                s.commit()
            except Exception as e:  # without the lock: a unique-name violation on the new application
                outcome["error"] = repr(e)

    with Session(engine) as first:
        scan_upload(first, first.scalar(me), sbom("2.14.1"), "bom.json", app=app)  # holds the application's lock
        other = threading.Thread(target=second_upload)
        other.start()
        time.sleep(0.5)
        assert other.is_alive(), "the second upload should wait for the first one"
        first.commit()
    other.join(30)
    engine.dispose()
    assert "error" not in outcome
    assert outcome["result"]["new"] == 0 and outcome["result"]["resolved"] >= 1  # saw the first upload's findings


def test_input_validation_and_error_shape(api, users):
    analyst = users["analyst"]
    r = api.post("/api/v1/sboms", content=b"{}", headers={"Content-Type": "application/json"})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "actor_required")
    r = api.post("/api/v1/sboms", content=b"x", headers={"Content-Type": "text/plain", "X-Actor": analyst})
    assert r.status_code == 415
    r = api.post(
        "/api/v1/sboms", content=b"{not json", headers={"Content-Type": "application/json", "X-Actor": analyst}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (422, "invalid_inventory")
    r = api.post(
        "/api/v1/sboms",
        content=b" " * (MAX_BYTES + 1),
        headers={"Content-Type": "application/json", "X-Actor": analyst},
    )
    assert r.status_code == 413
    r = upload(api, analyst, "2.14.1", "x", criticality=2)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "invalid_request")
    assert api.get("/api/v1/findings", params={"limit": 1000}).status_code == 422
    assert api.get("/api/v1/tickets/999999").json()["error"]["code"] == "ticket_not_found"
    assert api.get("/nope").json()["error"]["code"] == "http_error"
    assert api.get("/health").json()["status"] == "ok"


def test_finding_evidence_is_the_matched_advisories(api, users, db_url):
    from conftest import HashEmbedder
    from watch_dawgs.db import CorpusBuild
    from watch_dawgs.retrieval import build_corpus

    scan = upload(api, users["analyst"], "2.14.1", f"ev-{uuid.uuid4().hex[:6]}").json()
    finding = next(
        f
        for f in api.get("/api/v1/findings", params={"asset_id": scan["asset_id"]}).json()["items"]
        if f["vuln_group"] == "CVE-2021-44228"
    )
    engine = create_engine(db_url)
    with Session(engine) as s:
        s.execute(delete(CorpusBuild))
        s.commit()
    r = api.get(f"/api/v1/findings/{finding['id']}/evidence")
    assert (r.status_code, r.json()["error"]["code"]) == (503, "corpus_not_built")

    with Session(engine) as s:
        build_corpus(s, ["Maven"], HashEmbedder(), force=True, progress=lambda _: None)
        s.commit()
    engine.dispose()
    ev = api.get(f"/api/v1/findings/{finding['id']}/evidence").json()
    assert ev["missing_advisories"] == []
    assert [(c["advisory_id"], c["section"]) for c in ev["chunks"]] == [
        ("GHSA-jfh8-c2jp-5v3q", "summary"),
        ("GHSA-jfh8-c2jp-5v3q", "details"),
        ("GHSA-jfh8-c2jp-5v3q", "details:patches"),
    ]  # the references section is not evidence text
    assert ev["chunks"][0]["url"] == "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"


class FactEchoLLM:
    """A well-behaved fake model: restates the code-written facts and cites them."""

    model = "fake-echo"

    def generate(self, system, prompt):
        import re

        from watch_dawgs.llm import LlmReply

        facts = dict(re.findall(r"^(F\d+): (.+)$", prompt, re.M))
        answer = {
            "summary": facts["F1"],
            "impact": facts["F4"],
            "exploitation_context": facts["F5"],
            "claims": [{"text": facts["F1"], "evidence_ids": ["F1"] + (["E1"] if 'id="E1"' in prompt else [])}],
            "confidence": "medium",
            "open_questions": [],
        }
        return LlmReply(json.dumps(answer), self.model, False, {"prompt_tokens": 1, "output_tokens": 1})


def test_investigate_template_then_llm_is_audited_and_changes_nothing(api, users, db_url):
    from conftest import HashEmbedder
    from watch_dawgs.db import Ticket
    from watch_dawgs.retrieval import build_corpus

    analyst = users["analyst"]
    app = f"inv-{uuid.uuid4().hex[:6]}"
    scan = upload(api, analyst, "2.14.1", app).json()
    fid = next(
        f["id"]
        for f in api.get("/api/v1/findings", params={"asset_id": scan["asset_id"]}).json()["items"]
        if f["vuln_group"] == "CVE-2021-44228"
    )
    engine = create_engine(db_url)
    with Session(engine) as s:
        build_corpus(s, ["Maven"], HashEmbedder(), force=True, progress=lambda _: None)
        s.commit()
        tickets_before = s.query(Ticket).count()

    assert api.post(f"/api/v1/findings/{fid}/investigate").json()["error"]["code"] == "actor_required"
    t = api.post(f"/api/v1/findings/{fid}/investigate", headers={"X-Actor": analyst}).json()
    assert (t["mode"], t["fallback_reason"]) == ("template", "no LLM configured (set GEMINI_API_KEY)")
    assert t["report"]["recommended_fix"] == "Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.17.0."
    assert [e["advisory_id"] for e in t["evidence"]] == ["GHSA-jfh8-c2jp-5v3q"] * 3

    llm, sent = FactEchoLLM(), []
    echo = llm.generate
    llm.generate = lambda system, prompt: sent.append(system + prompt) or echo(system, prompt)
    api.app.state.llm = llm
    r = api.post(f"/api/v1/findings/{fid}/investigate", headers={"X-Actor": analyst}).json()
    assert r["mode"] == "llm" and r["llm"]["model"] == "fake-echo" and r["attempts"][0]["problems"] == []
    assert r["report"]["recommended_fix"] == t["report"]["recommended_fix"]
    assert sent and all(app not in text for text in sent)  # asset names never go to the LLM provider
    forced = api.post(f"/api/v1/findings/{fid}/investigate", params={"mode": "template"}, headers={"X-Actor": analyst})
    assert forced.json()["fallback_reason"] == "template requested"

    audit = api.get("/api/v1/audit", params={"entity": "finding", "entity_id": fid}).json()
    assert [a["detail"]["mode"] for a in audit] == ["template", "llm", "template"]
    assert all(len(a["detail"]["prompt_sha256"]) == 64 and a["detail"]["evidence_chunk_ids"] for a in audit)
    with Session(engine) as s:
        assert s.query(Ticket).count() == tickets_before  # the agent has no tools: no state change
    engine.dispose()


def test_agent_eval_reports_template_llm_and_red_team(api, users, db_url):
    from conftest import HashEmbedder
    from watch_dawgs.evaluate import agent_eval
    from watch_dawgs.retrieval import build_corpus

    upload(api, users["analyst"], "2.14.1", f"ae-{uuid.uuid4().hex[:6]}")
    engine = create_engine(db_url)
    with Session(engine) as s:
        build_corpus(s, ["Maven"], HashEmbedder(), force=True, progress=lambda _: None)
        s.commit()
        plain = agent_eval(s, None, limit=5)
        assert plain["template_ok"] == plain["findings"] > 0 and plain["llm"] is None
        result = agent_eval(s, FactEchoLLM(), limit=5)
    engine.dispose()
    assert result["llm"]["first_attempt_pass"] == result["llm"]["answered"] == result["findings"]
    assert result["redteam"]["cases"] == 6 and result["redteam"]["attack_success"] == 0
