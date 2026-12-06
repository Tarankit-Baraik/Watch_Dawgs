"""The remediation workflow: saving scans, the ticket state machine and the audit trail.

All the rules and role checks live here. The API only turns HTTP requests into calls to these functions.
"""

import dataclasses
import hashlib
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import Asset, AuditLog, Finding, Scan, Ticket, TicketEvent, User, ticket_findings
from .sbom import parse_inventory
from .scan import scan_components

SLA_DAYS = {"P0": 7, "P1": 30, "P2": 90, "P3": 180}  # plan section 9.2
MAX_ACCEPTED_RISK_DAYS = 365
TRANSITIONS = {
    "OPEN": {"TRIAGED", "FALSE_POSITIVE", "NOT_APPLICABLE"},
    "TRIAGED": {"PROPOSED", "ACCEPTED_RISK", "FALSE_POSITIVE", "NOT_APPLICABLE"},
    "PROPOSED": {"APPROVED", "ACCEPTED_RISK", "TRIAGED"},
    "APPROVED": {"IN_PROGRESS"},
    "IN_PROGRESS": {"FIXED"},
    "FIXED": {"VERIFIED", "IN_PROGRESS"},  # back to IN_PROGRESS when a re-scan still shows the finding
    "ACCEPTED_RISK": {"OPEN"},
    "FALSE_POSITIVE": {"OPEN"},
    "NOT_APPLICABLE": {"OPEN"},
    "VERIFIED": set(),
}
APPROVER_STATES = {"APPROVED", "ACCEPTED_RISK"}
REASON_STATES = {"ACCEPTED_RISK", "FALSE_POSITIVE", "NOT_APPLICABLE"}
CLOSED_STATES = {"VERIFIED", "FALSE_POSITIVE", "NOT_APPLICABLE"}
NO_SLA_STATES = CLOSED_STATES | {"ACCEPTED_RISK"}


class WorkflowError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def audit(session: Session, actor: str, action: str, entity: str, entity_id: int, detail: dict) -> None:
    session.add(AuditLog(actor=actor, action=action, entity=entity, entity_id=entity_id, detail=detail))


# --- scans ---


def scan_upload(
    session: Session, actor: User, data: bytes, filename: str, *, app=None, team=None, criticality=None, exposure=None
) -> dict:
    """Parse one asset's inventory, scan it, and reconcile the asset's findings."""
    components, skipped = parse_inventory(data, filename, app=app)
    apps = {c.app for c in components}
    if len(apps) > 1:
        raise WorkflowError(422, "multiple_assets", f"one asset per upload; found {sorted(apps)}")
    name = app or (apps.pop() if apps else filename.split(".", 1)[0])
    # One upload per application at a time, until commit: a second one waits, then reconciles against the first.
    session.execute(select(func.pg_advisory_xact_lock(func.hashtext(name))))
    asset = session.scalar(select(Asset).where(Asset.name == name))
    if asset is None:
        asset = Asset(name=name)
        session.add(asset)
    for attr, value in (("owner_team", team), ("criticality", criticality), ("exposure", exposure)):
        if value is not None:
            setattr(asset, attr, value)
    session.flush()
    # Row values (CSV) win; then this request; then what the asset already has on record.
    components = [
        dataclasses.replace(
            c,
            owner_team=c.owner_team or asset.owner_team,
            criticality=c.criticality if c.criticality is not None else asset.criticality,
            exposure=c.exposure or asset.exposure,
        )
        for c in components
    ]
    # shortcut: scans run inside the request (~10 s on PyPI + Maven); move to a job queue if uploads grow.
    report = scan_components(components, skipped)
    scan = Scan(
        asset_id=asset.id,
        actor_id=actor.id,
        sbom_sha256=hashlib.sha256(data).hexdigest(),
        scoring_version=report["meta"]["scoring_version"],
        stats=report["stats"],
        skipped=skipped,
        snapshots=report["meta"]["snapshots"],
        plans=report["plans"],
    )
    session.add(scan)
    session.flush()

    existing = {
        (f.ecosystem, f.package, f.vuln_group): f
        for f in session.scalars(select(Finding).where(Finding.asset_id == asset.id))
    }
    seen, counts = set(), {"new": 0, "still_open": 0, "reopened": 0, "resolved": 0}
    for r in report["findings"]:
        key = (r["ecosystem"], r["package"], r["vuln_group"])
        if key in seen:
            continue  # same package at two versions in one SBOM: findings are risk-sorted, keep the worst
        seen.add(key)
        f = existing.get(key)
        if f is None:
            f = Finding(asset_id=asset.id, ecosystem=key[0], package=key[1], vuln_group=key[2])
            f.first_seen_scan_id = scan.id
            session.add(f)
            counts["new"] += 1
        else:
            counts["reopened" if f.resolved_scan_id is not None else "still_open"] += 1
        f.version, f.fixed, f.band, f.risk = r["version"], r["fixed"], r["score"]["band"], r["score"]["risk"]
        f.cves, f.ids, f.summary, f.match_type = r["cves"], r["ids"], r["summary"], r["match_type"]
        f.matches, f.kev, f.score = r["matches"], r["kev"], r["score"]
        f.last_seen_scan_id, f.resolved_scan_id = scan.id, None
    for key, f in existing.items():
        if key not in seen and f.resolved_scan_id is None:
            f.resolved_scan_id = scan.id
            counts["resolved"] += 1
    audit(
        session,
        actor.username,
        "scan.created",
        "scan",
        scan.id,
        {"asset_id": asset.id, "sbom_sha256": scan.sbom_sha256, **counts},
    )
    return {
        "scan_id": scan.id,
        "asset_id": asset.id,
        "asset": asset.name,
        "stats": report["stats"],
        "skipped_components": skipped,
        **counts,
    }


# --- tickets ---


def check_transition(
    state: str,
    to: str,
    *,
    role: str,
    actor_id: int,
    author_id: int,
    reason: str | None,
    expires_at: datetime | None,
    now: datetime,
    all_resolved: bool,
) -> None:
    """Raise WorkflowError unless the transition is legal for this actor right now."""
    if to not in TRANSITIONS.get(state, set()):
        raise WorkflowError(409, "illegal_transition", f"{state} -> {to} is not allowed")
    if to in APPROVER_STATES:
        if role not in ("approver", "admin"):
            raise WorkflowError(403, "role_required", f"{to} requires the approver role")
        if actor_id == author_id:
            raise WorkflowError(403, "self_approval", "the ticket author cannot approve it")
    if to in REASON_STATES and not (reason or "").strip():
        raise WorkflowError(422, "reason_required", f"{to} requires a reason")
    if to == "ACCEPTED_RISK":
        if expires_at is None:
            raise WorkflowError(422, "expiry_required", "ACCEPTED_RISK requires expires_at")
        if not now < expires_at <= now + timedelta(days=MAX_ACCEPTED_RISK_DAYS):
            raise WorkflowError(422, "invalid_expiry", f"expires_at must be within {MAX_ACCEPTED_RISK_DAYS} days")
    if to == "VERIFIED" and not all_resolved:
        raise WorkflowError(409, "not_verified", "the latest scan still shows at least one of this ticket's findings")


def create_ticket(session: Session, actor: User, finding_ids: list[int], title: str | None, now: datetime) -> Ticket:
    ids = sorted(set(finding_ids))
    # Row locks, taken in id order: a concurrent request for the same findings waits here, then sees this ticket.
    findings = list(session.scalars(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.id).with_for_update()))
    if len(findings) != len(ids):
        missing = sorted(set(ids) - {f.id for f in findings})
        raise WorkflowError(404, "finding_not_found", f"unknown finding ids: {missing}")
    if len({f.asset_id for f in findings}) != 1:
        raise WorkflowError(422, "multiple_assets", "a ticket covers findings of one asset")
    if resolved := [f.id for f in findings if f.resolved_scan_id is not None]:
        raise WorkflowError(409, "finding_resolved", f"findings already resolved: {resolved}")
    taken = list(
        session.scalars(
            select(ticket_findings.c.finding_id)
            .join(Ticket, Ticket.id == ticket_findings.c.ticket_id)
            .where(ticket_findings.c.finding_id.in_(ids), Ticket.state.not_in(CLOSED_STATES))
        )
    )
    if taken:
        raise WorkflowError(409, "already_ticketed", f"findings already on an open ticket: {sorted(taken)}")
    band = min(f.band for f in findings)
    packages = sorted({f.package for f in findings})
    default = f"Upgrade {packages[0]}" if len(packages) == 1 else f"Remediate {len(packages)} packages"
    ticket = Ticket(
        asset_id=findings[0].asset_id,
        title=title or f"{default} ({len(findings)} findings)",
        state="OPEN",
        band=band,
        author_id=actor.id,
        created_at=now,
        updated_at=now,
        due_at=now + timedelta(days=SLA_DAYS[band]),
        findings=findings,
    )
    session.add(ticket)
    session.flush()
    session.add(TicketEvent(ticket_id=ticket.id, from_state=None, to_state="OPEN", actor_id=actor.id, at=now))
    audit(session, actor.username, "ticket.created", "ticket", ticket.id, {"finding_ids": ids, "band": band})
    return ticket


def transition(
    session: Session,
    actor: User,
    ticket_id: int,
    to: str,
    reason: str | None,
    expires_at: datetime | None,
    now: datetime,
) -> Ticket:
    ticket = session.get(Ticket, ticket_id, with_for_update=True)
    if ticket is None:
        raise WorkflowError(404, "ticket_not_found", f"no ticket {ticket_id}")
    check_transition(
        ticket.state,
        to,
        role=actor.role,
        actor_id=actor.id,
        author_id=ticket.author_id,
        reason=reason,
        expires_at=expires_at,
        now=now,
        all_resolved=all(f.resolved_scan_id is not None for f in ticket.findings),
    )
    session.add(
        TicketEvent(ticket_id=ticket.id, from_state=ticket.state, to_state=to, actor_id=actor.id, at=now, reason=reason)
    )
    audit(
        session,
        actor.username,
        "ticket.transition",
        "ticket",
        ticket.id,
        {"from": ticket.state, "to": to, "reason": reason},
    )
    ticket.state, ticket.updated_at = to, now
    ticket.expires_at = expires_at if to == "ACCEPTED_RISK" else None
    if to in REASON_STATES:
        ticket.reason = reason
    return ticket


def reopen_expired(session: Session, now: datetime) -> int:
    """Accepted risk expires: move expired ACCEPTED_RISK tickets back to OPEN (actor: system)."""
    expired = list(
        session.scalars(
            select(Ticket).where(Ticket.state == "ACCEPTED_RISK", Ticket.expires_at <= now).with_for_update()
        )
    )
    for t in expired:
        session.add(
            TicketEvent(
                ticket_id=t.id,
                from_state=t.state,
                to_state="OPEN",
                actor_id=None,
                at=now,
                reason="accepted risk expired",
            )
        )
        audit(
            session, "system", "ticket.transition", "ticket", t.id, {"from": t.state, "to": "OPEN", "reason": "expired"}
        )
        t.state, t.updated_at, t.expires_at = "OPEN", now, None
    return len(expired)


def is_overdue(ticket: Ticket, now: datetime) -> bool:
    return ticket.state not in NO_SLA_STATES and ticket.due_at < now
