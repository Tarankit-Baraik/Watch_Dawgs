from datetime import UTC, datetime, timedelta

import pytest

from watch_dawgs.workflow import TRANSITIONS, WorkflowError, check_transition

NOW = datetime(2026, 11, 28, tzinfo=UTC)
AUTHOR, OTHER = 1, 2


def ok(state, to, role="analyst", actor=AUTHOR, **kw):
    args = dict(reason=None, expires_at=None, now=NOW, all_resolved=False) | kw
    check_transition(state, to, role=role, actor_id=actor, author_id=AUTHOR, **args)


def fails(code, *a, **kw):
    with pytest.raises(WorkflowError) as e:
        ok(*a, **kw)
    assert e.value.code == code
    return e.value


def test_happy_path_to_verified():
    ok("OPEN", "TRIAGED")
    ok("TRIAGED", "PROPOSED")
    ok("PROPOSED", "APPROVED", role="approver", actor=OTHER)
    ok("APPROVED", "IN_PROGRESS")
    ok("IN_PROGRESS", "FIXED")
    ok("FIXED", "VERIFIED", all_resolved=True)


@pytest.mark.parametrize("state,to", [("OPEN", "APPROVED"), ("OPEN", "VERIFIED"), ("IN_PROGRESS", "VERIFIED"),
                                      ("VERIFIED", "OPEN"), ("APPROVED", "FIXED")])  # fmt: skip
def test_illegal_transitions(state, to):
    assert fails("illegal_transition", state, to).status == 409


def test_verified_needs_a_clean_rescan():
    assert fails("not_verified", "FIXED", "VERIFIED", all_resolved=False).status == 409


def test_approval_needs_role_and_a_second_person():
    assert fails("role_required", "PROPOSED", "APPROVED", role="analyst", actor=OTHER).status == 403
    assert fails("self_approval", "PROPOSED", "APPROVED", role="approver", actor=AUTHOR).status == 403
    ok("PROPOSED", "APPROVED", role="admin", actor=OTHER)


def test_accepted_risk_needs_approver_reason_and_bounded_expiry():
    good = dict(role="approver", actor=OTHER, reason="compensating WAF rule", expires_at=NOW + timedelta(days=90))
    ok("TRIAGED", "ACCEPTED_RISK", **good)
    fails("reason_required", "TRIAGED", "ACCEPTED_RISK", **(good | {"reason": "  "}))
    fails("expiry_required", "TRIAGED", "ACCEPTED_RISK", **(good | {"expires_at": None}))
    fails("invalid_expiry", "TRIAGED", "ACCEPTED_RISK", **(good | {"expires_at": NOW - timedelta(days=1)}))
    fails("invalid_expiry", "TRIAGED", "ACCEPTED_RISK", **(good | {"expires_at": NOW + timedelta(days=366)}))


def test_dispositions_need_a_reason():
    fails("reason_required", "OPEN", "FALSE_POSITIVE")
    ok("OPEN", "FALSE_POSITIVE", reason="component not in the runtime image")
    ok("FALSE_POSITIVE", "OPEN")


def test_every_state_is_reachable_and_verified_is_terminal():
    reachable, frontier = {"OPEN"}, ["OPEN"]
    while frontier:
        for nxt in TRANSITIONS[frontier.pop()]:
            if nxt not in reachable:
                reachable.add(nxt)
                frontier.append(nxt)
    assert reachable == set(TRANSITIONS)
    assert TRANSITIONS["VERIFIED"] == set()
