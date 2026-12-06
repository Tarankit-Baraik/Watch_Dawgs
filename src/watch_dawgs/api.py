"""HTTP API (FastAPI). Run locally: `uvicorn watch_dawgs.api:app --host 127.0.0.1`.

Identity is the `X-Actor` header naming a seeded user.
shortcut: header identity is not authentication; add real login before any shared deployment.
"""

import hashlib
import json
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException

from . import __version__, feeds
from .config import load_dotenv
from .db import STATES, AdvisoryChunk, Asset, AuditLog, CorpusBuild, Finding, Scan, Ticket, User, make_engine
from .investigate import build_pack, investigate_pack, render_prompt
from .llm import GeminiClient
from .sbom import EXPOSURES, MAX_BYTES, SbomError
from .workflow import (
    TRANSITIONS,
    WorkflowError,
    audit,
    create_ticket,
    is_overdue,
    reopen_expired,
    scan_upload,
    transition,
)

Band = Literal["P0", "P1", "P2", "P3"]
State = Literal[STATES]
UPLOAD_TYPES = {
    "application/json": "upload.cdx.json",
    "application/vnd.cyclonedx+json": "upload.cdx.json",
    "text/csv": "upload.csv",
}


# --- schemas ---


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class FindingBrief(Out):
    id: int
    asset_id: int
    ecosystem: str
    package: str
    version: str
    vuln_group: str
    band: str
    risk: float
    fixed: str | None
    kev: dict | None
    status: str


class FindingDetail(FindingBrief):
    cves: list[str]
    ids: list[str]
    summary: str
    match_type: str
    matches: list[dict]
    score: dict
    first_seen_scan_id: int
    last_seen_scan_id: int
    resolved_scan_id: int | None


class FindingPage(BaseModel):
    total: int
    items: list[FindingBrief]


class EvidenceChunk(BaseModel):
    chunk_id: int
    advisory_id: str
    section: str
    text: str
    url: str


class EvidenceOut(BaseModel):
    finding_id: int
    chunks: list[EvidenceChunk]
    missing_advisories: list[str]


class InvestigationOut(BaseModel):
    finding_id: int
    mode: Literal["llm", "template"]
    report: dict
    llm: dict | None
    fallback_reason: str | None
    attempts: list[dict]
    facts: list[dict]
    evidence: list[dict]


class AssetOut(Out):
    id: int
    name: str
    owner_team: str | None
    criticality: float | None
    exposure: str | None
    open_by_band: dict[str, int] = {}


class ScanResult(BaseModel):
    scan_id: int
    asset_id: int
    asset: str
    stats: dict
    skipped_components: dict
    new: int
    still_open: int
    reopened: int
    resolved: int


class PlanOut(BaseModel):
    package: str
    ecosystem: str
    current: str
    target: str | None
    status: str
    major_jump: bool | None
    risk_removed: float
    remaining_at_target: list[str]
    finding_ids: list[int]


class PlanList(BaseModel):
    scan_id: int
    created_at: datetime
    plans: list[PlanOut]


class EventOut(BaseModel):
    from_state: str | None
    to_state: str
    actor: str
    at: datetime
    reason: str | None


class TicketOut(Out):
    id: int
    asset_id: int
    title: str
    state: str
    band: str
    author: str
    created_at: datetime
    updated_at: datetime
    due_at: datetime
    overdue: bool
    expires_at: datetime | None
    reason: str | None
    finding_ids: list[int]
    next_states: list[str]  # legal transitions from the current state (server-side state machine)


class TicketDetail(TicketOut):
    events: list[EventOut]


class TicketCreate(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=500)
    title: str | None = Field(None, min_length=1, max_length=300)


class TransitionIn(BaseModel):
    to: State
    reason: str | None = Field(None, max_length=2000)
    expires_at: datetime | None = None


class AuditOut(Out):
    id: int
    at: datetime
    actor: str
    action: str
    entity: str
    entity_id: int
    detail: dict


# --- dependencies ---


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


def get_actor(session: SessionDep, x_actor: Annotated[str | None, Header(max_length=64)] = None) -> User:
    if not x_actor:
        raise WorkflowError(401, "actor_required", "send the X-Actor header with a known username")
    user = session.scalar(select(User).where(User.username == x_actor))
    if user is None:
        raise WorkflowError(401, "unknown_actor", "X-Actor does not name a known user")
    return user


ActorDep = Annotated[User, Depends(get_actor)]


def _now() -> datetime:
    return datetime.now(UTC)


def _ticket_out(t: Ticket, now: datetime, detail: bool = False) -> TicketOut:
    base = dict(
        id=t.id,
        asset_id=t.asset_id,
        title=t.title,
        state=t.state,
        band=t.band,
        author=t.author.username,
        created_at=t.created_at,
        updated_at=t.updated_at,
        due_at=t.due_at,
        overdue=is_overdue(t, now),
        expires_at=t.expires_at,
        reason=t.reason,
        finding_ids=[f.id for f in t.findings],
        next_states=sorted(TRANSITIONS[t.state]),
    )
    if not detail:
        return TicketOut(**base)
    events = [
        EventOut(
            from_state=e.from_state,
            to_state=e.to_state,
            actor=e.actor.username if e.actor else "system",
            at=e.at,
            reason=e.reason,
        )
        for e in t.events
    ]
    return TicketDetail(**base, events=events)


def _get(session: Session, model, id_: int, what: str):
    obj = session.get(model, id_)
    if obj is None:
        raise WorkflowError(404, f"{what}_not_found", f"no {what} {id_}")
    return obj


# --- routes ---

router = APIRouter()


@router.get("/health")
def health(session: SessionDep) -> dict:
    session.execute(text("SELECT 1"))
    return {"status": "ok", "version": __version__}


@router.post("/api/v1/sboms", status_code=201)
async def upload_sbom(
    request: Request,
    session: SessionDep,
    actor: ActorDep,
    app: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    team: Annotated[str | None, Query(max_length=200)] = None,
    criticality: Annotated[float | None, Query(ge=0.5, le=1.0)] = None,
    exposure: Annotated[Literal[EXPOSURES] | None, Query()] = None,
) -> ScanResult:
    """Upload one asset's CycloneDX JSON or CSV inventory; scan it and reconcile its findings."""
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type not in UPLOAD_TYPES:
        raise WorkflowError(415, "unsupported_media_type", f"send one of {sorted(UPLOAD_TYPES)}")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BYTES:
            raise WorkflowError(413, "too_large", f"inventory exceeds {MAX_BYTES} bytes")

    def work() -> dict:
        result = scan_upload(
            session,
            actor,
            bytes(body),
            UPLOAD_TYPES[content_type],
            app=app,
            team=team,
            criticality=criticality,
            exposure=exposure,
        )
        reopen_expired(session, _now())
        session.commit()
        return result

    return ScanResult(**await run_in_threadpool(work))


@router.get("/api/v1/users")
def list_users(session: SessionDep) -> list[dict]:
    """Seeded demo identities for the UI's profile picker (usernames and roles only)."""
    return [
        {"username": u, "role": r} for u, r in session.execute(select(User.username, User.role).order_by(User.username))
    ]


@router.get("/api/v1/assets")
def list_assets(session: SessionDep) -> list[AssetOut]:
    counts: dict[int, dict[str, int]] = {}
    rows = session.execute(
        select(Finding.asset_id, Finding.band, func.count())
        .where(Finding.resolved_scan_id.is_(None))
        .group_by(Finding.asset_id, Finding.band)
    )
    for asset_id, band, n in rows:
        counts.setdefault(asset_id, {})[band] = n
    assets = session.scalars(select(Asset).order_by(Asset.name))
    return [AssetOut.model_validate(a).model_copy(update={"open_by_band": counts.get(a.id, {})}) for a in assets]


@router.get("/api/v1/findings")
def list_findings(
    session: SessionDep,
    priority: Band | None = None,
    team: Annotated[str | None, Query(max_length=200)] = None,
    asset_id: int | None = None,
    status: Literal["open", "resolved", "all"] = "open",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    search: Annotated[str | None, Query(max_length=200)] = None,
    sort: Literal["priority", "risk_desc", "risk_asc", "package", "newest"] = "priority",
) -> FindingPage:
    q = select(Finding).join(Asset, Asset.id == Finding.asset_id)
    if search:  # case-insensitive substring of package or vulnerability id; strpos needs no LIKE escaping
        needle = search.strip().lower()
        q = q.where(
            or_(
                func.strpos(func.lower(Finding.package), needle) > 0,
                func.strpos(func.lower(Finding.vuln_group), needle) > 0,
            )
        )
    if priority:
        q = q.where(Finding.band == priority)
    if team:
        q = q.where(Asset.owner_team == team)
    if asset_id is not None:
        q = q.where(Finding.asset_id == asset_id)
    if status != "all":
        q = q.where(Finding.resolved_scan_id.is_(None) if status == "open" else Finding.resolved_scan_id.is_not(None))
    total = session.scalar(select(func.count()).select_from(q.subquery())) or 0
    order = {
        "priority": (Finding.band, Finding.risk.desc()),
        "risk_desc": (Finding.risk.desc(),),
        "risk_asc": (Finding.risk,),
        "package": (Finding.package, Finding.band),
        "newest": (Finding.first_seen_scan_id.desc(),),
    }[sort]
    rows = session.scalars(q.order_by(*order, Finding.id).limit(limit).offset(offset))
    return FindingPage(total=total, items=[FindingBrief.model_validate(f) for f in rows])


@router.get("/api/v1/assets/{asset_id}/findings")
def asset_findings(
    session: SessionDep,
    asset_id: int,
    status: Literal["open", "resolved", "all"] = "open",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    _get(session, Asset, asset_id, "asset")
    return list_findings(session, asset_id=asset_id, status=status, limit=limit, offset=offset)


@router.get("/api/v1/findings/{finding_id}")
def get_finding(session: SessionDep, finding_id: int) -> FindingDetail:
    return FindingDetail.model_validate(_get(session, Finding, finding_id, "finding"))


@router.get("/api/v1/findings/{finding_id}/evidence")
def finding_evidence(session: SessionDep, finding_id: int) -> EvidenceOut:
    """Advisory text chunks for exactly the OSV records that matched this finding (structured, no ranking)."""
    finding = _get(session, Finding, finding_id, "finding")
    if session.scalar(select(func.count()).select_from(CorpusBuild)) == 0:
        raise WorkflowError(503, "corpus_not_built", "run `watch-dawgs index build` first")
    record_ids = sorted({m["record_id"] for m in finding.matches})
    rows = session.execute(
        select(AdvisoryChunk.id, AdvisoryChunk.advisory_id, AdvisoryChunk.section, AdvisoryChunk.text)
        .where(AdvisoryChunk.advisory_id.in_(record_ids))
        .order_by(AdvisoryChunk.advisory_id, AdvisoryChunk.id)
    )
    chunks = [
        EvidenceChunk(chunk_id=i, advisory_id=a, section=s, text=t, url=f"https://osv.dev/vulnerability/{a}")
        for i, a, s, t in rows
    ]
    found = {c.advisory_id for c in chunks}
    return EvidenceOut(
        finding_id=finding.id, chunks=chunks, missing_advisories=[r for r in record_ids if r not in found]
    )


@router.post("/api/v1/findings/{finding_id}/investigate")
def investigate_finding(
    request: Request, session: SessionDep, actor: ActorDep, finding_id: int, mode: Literal["auto", "template"] = "auto"
) -> InvestigationOut:
    """Evidence-bound explanation. `auto` uses Gemini when GEMINI_API_KEY is set; the answer is served only if
    it passes the grounding verifier, otherwise the template report is served and `fallback_reason` says why."""
    finding = _get(session, Finding, finding_id, "finding")
    if session.scalar(select(func.count()).select_from(CorpusBuild)) == 0:
        raise WorkflowError(503, "corpus_not_built", "run `watch-dawgs index build` first")
    pack = build_pack(session, finding)
    llm = request.app.state.llm if mode == "auto" else None
    result = investigate_pack(pack, llm)
    if mode == "template":
        result["fallback_reason"] = "template requested"
    audit(
        session,
        actor.username,
        "investigation.created",
        "finding",
        finding.id,
        {
            "mode": result["mode"],
            "llm": result["llm"],
            "fallback_reason": result["fallback_reason"],
            "prompt_sha256": hashlib.sha256(render_prompt(pack).encode()).hexdigest(),
            "evidence_chunk_ids": [e["chunk_id"] for e in pack["evidence"]],
            "attempt_problems": [a["problems"] for a in result["attempts"]],
            "report": result["report"],
        },
    )
    session.commit()
    evidence = [
        {k: e[k] for k in ("id", "chunk_id", "advisory_id", "section")}
        | {"url": f"https://osv.dev/vulnerability/{e['advisory_id']}"}
        for e in pack["evidence"]
    ]
    return InvestigationOut(finding_id=finding.id, **result, facts=pack["facts"], evidence=evidence)


@router.get("/api/v1/plans/{asset_id}")
def get_plans(session: SessionDep, asset_id: int) -> PlanList:
    _get(session, Asset, asset_id, "asset")
    scan = session.scalar(select(Scan).where(Scan.asset_id == asset_id).order_by(Scan.id.desc()).limit(1))
    if scan is None:
        raise WorkflowError(404, "no_scan", f"asset {asset_id} has no scans")
    open_ids: dict[tuple[str, str], dict[str, int]] = {}
    for f in session.scalars(select(Finding).where(Finding.asset_id == asset_id, Finding.resolved_scan_id.is_(None))):
        open_ids.setdefault((f.ecosystem, f.package), {})[f.vuln_group] = f.id
    plans = []
    for p in scan.plans:
        groups = open_ids.get((p["ecosystem"], p["package"]), {})
        plans.append(PlanOut(**p, finding_ids=sorted(groups[g] for g in p["clears"] if g in groups)))
    return PlanList(scan_id=scan.id, created_at=scan.created_at, plans=plans)


@router.post("/api/v1/tickets", status_code=201)
def post_ticket(session: SessionDep, actor: ActorDep, body: TicketCreate) -> TicketOut:
    now = _now()
    ticket = create_ticket(session, actor, body.finding_ids, body.title, now)
    session.commit()
    return _ticket_out(ticket, now)


@router.get("/api/v1/tickets")
def list_tickets(
    session: SessionDep, state: State | None = None, asset_id: int | None = None, overdue: bool | None = None
) -> list[TicketOut]:
    now = _now()
    if reopen_expired(session, now):
        session.commit()
    q = select(Ticket).order_by(Ticket.due_at, Ticket.id)
    if state:
        q = q.where(Ticket.state == state)
    if asset_id is not None:
        q = q.where(Ticket.asset_id == asset_id)
    out = [_ticket_out(t, now) for t in session.scalars(q)]
    return [t for t in out if overdue is None or t.overdue == overdue]


@router.get("/api/v1/tickets/{ticket_id}")
def get_ticket(session: SessionDep, ticket_id: int) -> TicketDetail:
    now = _now()
    if reopen_expired(session, now):
        session.commit()
    return _ticket_out(_get(session, Ticket, ticket_id, "ticket"), now, detail=True)


@router.post("/api/v1/tickets/{ticket_id}/transition")
def post_transition(session: SessionDep, actor: ActorDep, ticket_id: int, body: TransitionIn) -> TicketDetail:
    now = _now()
    expires = body.expires_at.replace(tzinfo=body.expires_at.tzinfo or UTC) if body.expires_at else None
    ticket = transition(session, actor, ticket_id, body.to, body.reason, expires, now)
    session.commit()
    return _ticket_out(ticket, now, detail=True)


@router.get("/api/v1/ingest-runs")
def ingest_runs(limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
    manifest = feeds.data_dir() / "ingest_runs.jsonl"
    runs = [json.loads(x) for x in manifest.read_text(encoding="utf-8").splitlines()] if manifest.exists() else []
    latest = {}
    for r in runs:
        if r.get("path"):
            latest[r["source"]] = r["fetched_at"]
    now = _now()
    age = {s: round((now - datetime.fromisoformat(t)).total_seconds() / 3600, 1) for s, t in latest.items()}
    return {"latest_age_hours": age, "runs": runs[-limit:][::-1]}


@router.get("/api/v1/audit")
def list_audit(
    session: SessionDep,
    entity: Annotated[str | None, Query(max_length=32)] = None,
    entity_id: int | None = None,
    actor: Annotated[str | None, Query(max_length=64)] = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    order: Literal["desc", "asc"] = "desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditOut]:
    q = select(AuditLog).order_by(AuditLog.id.desc() if order == "desc" else AuditLog.id).limit(limit)
    if actor:
        q = q.where(AuditLog.actor == actor)
    if action:
        q = q.where(AuditLog.action == action)
    if entity:
        q = q.where(AuditLog.entity == entity)
    if entity_id is not None:
        q = q.where(AuditLog.entity_id == entity_id)
    return [AuditOut.model_validate(a) for a in session.scalars(q)]


# --- app ---


def _error(status: int, code: str, message: str, details=None) -> JSONResponse:
    body = {"code": code, "message": message} | ({"details": details} if details else {})
    return JSONResponse(status_code=status, content={"error": body})


def create_app(database_url: str | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if database_url is None:  # live server: read .env; tests pass a URL and never load it
            load_dotenv()
        engine = make_engine(database_url)
        app.state.sessions = sessionmaker(engine, expire_on_commit=False)
        app.state.llm = GeminiClient.from_env()  # None without GEMINI_API_KEY: template mode
        yield
        engine.dispose()

    app = FastAPI(title="Watch_Dawgs", version=__version__, lifespan=lifespan)
    app.include_router(router)

    @app.exception_handler(WorkflowError)
    async def workflow_error(_: Request, e: WorkflowError):
        return _error(e.status, e.code, e.message)

    @app.exception_handler(SbomError)
    async def sbom_error(_: Request, e: SbomError):
        return _error(422, "invalid_inventory", str(e))

    @app.exception_handler(feeds.FeedError)
    async def feed_error(_: Request, e: feeds.FeedError):
        return _error(503, "feed_unavailable", str(e))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, e: RequestValidationError):
        details = [{"loc": list(err["loc"]), "msg": err["msg"]} for err in e.errors()]
        return _error(422, "invalid_request", "request validation failed", details)

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, e: HTTPException):
        return _error(e.status_code, "http_error", str(e.detail))

    @app.exception_handler(Exception)
    async def unexpected(_: Request, e: Exception):
        return _error(500, "internal_error", "unexpected server error")  # no stack trace or paths to clients

    return app


app = create_app()
