"""ta-policy-tree 10.2 (G15), ta-git-gate 7.16-7.18: the gate counts accepted pushes against the policy's limits, per repo, in all, and in flight."""

import asyncio
import io
import os
import tempfile

import pytest
from factory import policy_set

from terracotta_general.audit import AuditLog
from terracotta_general.gate.app import Budget
from terracotta_general.gate.control import ask, serve

LIMITS = {"grants": {"push": {"limits": {"per_repo_per_day": 2, "per_day": 3, "max_concurrent": 2}}}}


def push(b, repo, p, ok=True):
    why = b.admit(repo, p)
    if why is None:
        b.done(repo, ok)
    return why


def test_limits_per_repo_per_day_in_flight_and_the_rolling_day():
    now = [0.0]
    b, p = Budget(lambda: now[0]), policy_set(LIMITS, **{"o/a": {}, "o/b": {}, "o/c": {"grants": {"push": {"limits": {"per_repo_per_day": 1}}}}})
    assert b.admit("o/a", p) is None and b.admit("o/a", p) is None
    assert b.admit("o/a", p) == "too many pushes in flight"               # in-flight pushes count against max_concurrent
    b.done("o/a", True); b.done("o/a", True)
    assert b.admit("o/a", p) == "daily push limit for this repo reached"   # o/a: 2 accepted in the last day
    assert push(b, "o/b", p) is None                                       # the third push of the day
    assert b.admit("o/b", p) == "daily push limit reached"                 # per_day is 3
    now[0] += 86401                                                        # the day rolls over
    assert push(b, "o/c", p) is None and b.admit("o/c", p) == "daily push limit for this repo reached"  # a repo's own override


def test_only_accepted_pushes_are_counted():
    b, p = Budget(), policy_set(LIMITS, **{"o/a": {}})
    for _ in range(10):
        assert push(b, "o/a", p, ok=False) is None                         # refused or failed pushes spend nothing
    assert push(b, "o/a", p) is None and push(b, "o/a", p) is None
    assert b.admit("o/a", p) == "daily push limit for this repo reached"   # N accepted, then the budget reason


def test_retry_after_is_when_the_oldest_counting_push_ages_out():
    now = [1000.0]
    b, p = Budget(lambda: now[0]), policy_set({"grants": {"push": {"limits": {"per_repo_per_day": 2, "per_day": 3, "max_concurrent": 2}}}}, **{"o/a": {}, "o/b": {}})
    push(b, "o/b", p)
    now[0] += 100
    push(b, "o/a", p); push(b, "o/a", p)
    why = b.admit("o/a", p)
    assert why == "daily push limit reached"  # three counted pushes is the day's limit
    assert b.retry_after("o/a", why) == 86400 - 100 + 1  # the day's oldest is o/b's, 100s ago
    now[0] += 50
    assert b.retry_after("o/a", "daily push limit for this repo reached") == 86400 + 1 - 50  # o/a's oldest push was 50s ago
    assert b.retry_after("o/a", "too many pushes in flight") == Budget.IN_FLIGHT_RETRY


def test_show_and_reset():
    b, p = Budget(), policy_set(LIMITS, **{"o/a": {}, "o/b": {}})
    push(b, "o/a", p); push(b, "o/a", p); push(b, "o/b", p)
    assert b.show() == {"counted": 3, "in_flight": 0, "repos": {"o/a": 2, "o/b": 1}}
    assert b.reset("o/a") == 2 and b.show()["repos"] == {"o/b": 1}
    assert push(b, "o/a", p) is None                                       # a reset lets the next push through
    assert b.reset() == 2 and b.show()["counted"] == 0


@pytest.mark.covers("gate-budget-reset")
def test_control_socket_is_0600_shows_resets_and_audits_the_uid():
    async def go():
        buf = io.StringIO()
        b, p = Budget(), policy_set(LIMITS, **{"o/a": {}})
        push(b, "o/a", p)
        path = os.path.join(tempfile.mkdtemp(), "c.sock")
        server = await serve(path, b, AuditLog(buf))
        try:
            assert oct(os.stat(path).st_mode & 0o777) == "0o600"
            assert (await ask(path, {"op": "show"}))["repos"] == {"o/a": 1}
            assert (await ask(path, {"op": "reset", "repo": "o/a"}))["cleared"] == 1
            assert not (await ask(path, {"op": "drop"}))["ok"]
        finally:
            server.close()
        return buf.getvalue()
    rec = asyncio.run(go())
    assert '"event":"gate-budget-reset"' in rec.replace(" ", "") and f'"uid":{os.getuid()}' in rec.replace(" ", "")
