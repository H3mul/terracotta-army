"""ta-policy-tree 10.2 (G15): the gate counts pushes against the policy's limits, per repo, in all, and in flight."""

from factory import policy_set

from terracotta_general.gate.app import Budget

LIMITS = {"grants": {"push": {"limits": {"per_repo_per_day": 2, "per_day": 3, "max_concurrent": 2}}}}


def test_limits_per_repo_per_day_in_flight_and_the_rolling_day():
    now = [0.0]
    b, p = Budget(lambda: now[0]), policy_set(LIMITS, **{"o/a": {}, "o/b": {}, "o/c": {"grants": {"push": {"limits": {"per_repo_per_day": 1}}}}})
    assert b.admit("o/a", p) is None and b.admit("o/a", p) is None
    assert b.admit("o/a", p) == "too many pushes in flight"
    b.done(); b.done()
    assert b.admit("o/a", p) == "daily push limit for this repo reached"   # o/a: 2 in the last day
    assert b.admit("o/b", p) is None                                       # the third push of the day
    b.done()
    assert b.admit("o/b", p) == "daily push limit reached"                 # per_day is 3
    now[0] += 86401                                                        # the day rolls over
    assert b.admit("o/c", p) is None and b.admit("o/c", p) == "daily push limit for this repo reached"  # a repo's own override
