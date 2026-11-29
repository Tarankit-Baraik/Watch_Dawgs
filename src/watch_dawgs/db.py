"""The Postgres models and engine (SQLAlchemy 2). Change the schema only through an Alembic migration in
migrations/."""

import os
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    Computed,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Table,
    Text,
    UniqueConstraint,
    cast,
    create_engine,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import UserDefinedType

ROLES = ("analyst", "approver", "admin")
STATES = (
    "OPEN",
    "TRIAGED",
    "PROPOSED",
    "APPROVED",
    "IN_PROGRESS",
    "FIXED",
    "VERIFIED",
    "ACCEPTED_RISK",
    "FALSE_POSITIVE",
    "NOT_APPLICABLE",
)


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    type_annotation_map = {dict: JSONB, list: JSONB, datetime: DateTime(timezone=True)}


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint(_in("role", ROLES), name="ck_users_role"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16))


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    owner_team: Mapped[str | None] = mapped_column(String(200))
    criticality: Mapped[float | None] = mapped_column(Float)
    exposure: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    sbom_sha256: Mapped[str] = mapped_column(String(64))
    scoring_version: Mapped[str] = mapped_column(String(32))
    stats: Mapped[dict]
    skipped: Mapped[dict]
    snapshots: Mapped[dict]
    plans: Mapped[list]


class Finding(Base):
    """One vulnerability group in one package of one asset. Version is an attribute: an upgrade that
    still leaves the package affected keeps the same finding open."""

    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "ecosystem", "package", "vuln_group"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(16))
    package: Mapped[str] = mapped_column(String(500))
    vuln_group: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(200))
    fixed: Mapped[str | None] = mapped_column(String(200))
    band: Mapped[str] = mapped_column(String(2), index=True)
    risk: Mapped[float] = mapped_column(Float)
    cves: Mapped[list]
    ids: Mapped[list]
    summary: Mapped[str] = mapped_column(Text)
    match_type: Mapped[str] = mapped_column(String(16))
    matches: Mapped[list]
    kev: Mapped[dict | None]
    score: Mapped[dict]
    first_seen_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    last_seen_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    resolved_scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"))

    @property
    def status(self) -> str:
        return "open" if self.resolved_scan_id is None else "resolved"


ticket_findings = Table(
    "ticket_findings",
    Base.metadata,
    Column("ticket_id", ForeignKey("tickets.id"), primary_key=True),
    Column("finding_id", ForeignKey("findings.id"), primary_key=True),
)


class Ticket(Base):
    __tablename__ = "tickets"
    __table_args__ = (CheckConstraint(_in("state", STATES), name="ck_tickets_state"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    state: Mapped[str] = mapped_column(String(20), index=True)
    band: Mapped[str] = mapped_column(String(2))
    author_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]
    due_at: Mapped[datetime]
    expires_at: Mapped[datetime | None]
    reason: Mapped[str | None] = mapped_column(Text)
    author: Mapped[User] = relationship()
    findings: Mapped[list[Finding]] = relationship(secondary=ticket_findings, order_by=Finding.id)
    events: Mapped[list["TicketEvent"]] = relationship(order_by="TicketEvent.id")


class TicketEvent(Base):
    """Append-only (database trigger)."""

    __tablename__ = "ticket_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id"), index=True)
    from_state: Mapped[str | None] = mapped_column(String(20))
    to_state: Mapped[str] = mapped_column(String(20))
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))  # None = system (e.g. expiry)
    at: Mapped[datetime]
    reason: Mapped[str | None] = mapped_column(Text)
    actor: Mapped[User | None] = relationship()


class AuditLog(Base):
    """Append-only (database trigger): every state-changing action."""

    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    entity: Mapped[str] = mapped_column(String(32))
    entity_id: Mapped[int]
    detail: Mapped[dict]


EMBED_DIM = 384


class Vector(UserDefinedType):
    """pgvector column; values are lists of floats."""

    cache_ok = True

    def __init__(self, dim: int):
        self.dim = dim

    def get_col_spec(self, **kw) -> str:
        return f"vector({self.dim})"

    def bind_expression(self, bindvalue):
        return cast(bindvalue, self)

    def bind_processor(self, dialect):
        return lambda v: None if v is None else "[" + ",".join(f"{x:.7g}" for x in v) + "]"

    def result_processor(self, dialect, coltype):
        return lambda v: None if v is None else [float(x) for x in v.strip("[]").split(",")]


class Advisory(Base):
    """One OSV record from a snapshot, for retrieval. Rebuilt wholesale by `watch-dawgs index build`."""

    __tablename__ = "advisories"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    ecosystem: Mapped[str] = mapped_column(String(16))
    vuln_group: Mapped[str] = mapped_column(String(100), index=True)
    packages: Mapped[list]
    aliases: Mapped[list]
    cwes: Mapped[list]
    summary: Mapped[str] = mapped_column(Text)
    published: Mapped[str | None] = mapped_column(String(40))
    modified: Mapped[str | None] = mapped_column(String(40))
    references: Mapped[list]
    snapshot_sha256: Mapped[str] = mapped_column(String(64))


class AdvisoryChunk(Base):
    __tablename__ = "advisory_chunks"
    __table_args__ = (
        Index("ix_advisory_chunks_tsv", "tsv", postgresql_using="gin"),
        Index("ix_advisory_chunks_packages", "packages", postgresql_using="gin"),
        # shortcut: no HNSW index; exact cosine scan is milliseconds at ~50k chunks and keeps evals
        # reproducible. Add `USING hnsw (embedding vector_cosine_ops)` past ~1M chunks.
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    advisory_id: Mapped[str] = mapped_column(ForeignKey("advisories.id", ondelete="CASCADE"), index=True)
    vuln_group: Mapped[str] = mapped_column(String(100), index=True)
    ecosystem: Mapped[str] = mapped_column(String(16))
    packages: Mapped[list]
    section: Mapped[str] = mapped_column(String(100))
    text: Mapped[str] = mapped_column(Text)
    tsv = mapped_column(TSVECTOR, Computed("to_tsvector('english', text)", persisted=True))
    embedding = mapped_column(Vector(EMBED_DIM))


class CorpusBuild(Base):
    __tablename__ = "corpus_builds"
    id: Mapped[int] = mapped_column(primary_key=True)
    built_at: Mapped[datetime] = mapped_column(server_default=func.now())
    snapshots: Mapped[dict]
    embed_model: Mapped[str] = mapped_column(String(100))
    advisories: Mapped[int]
    chunks: Mapped[int]


def make_engine(url: str | None = None) -> Engine:
    url = url or os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL is not set; see .env.example")
    return create_engine(url, pool_pre_ping=True)
