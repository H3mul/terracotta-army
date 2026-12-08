"""The policy-coverage rule (ta-git-gate G13): policy support cannot grow without tests.

Every gate rule id, `write.push.gate` key, loader rejection and gate audit event must be named by a
`@pytest.mark.covers(...)` marker. A rule needs an accepting and a refusing case, each at unit level and
against real git. A marker naming something that does not exist is stale and fails too.
"""

from __future__ import annotations

# git never runs `pre-receive` for a push with no commands, and hands it only well-formed lowercase object ids.
NOT_REACHABLE_VIA_GIT = {"no-commands", "bad-sha"}


def vocabulary() -> dict[str, dict[str, set[str]]]:
    """kind -> id -> the (case, layer) pairs it needs."""
    from terracotta_general.gate.events import GATE_EVENTS
    from terracotta_general.gate.validator import RULES
    from terracotta_general.policy import GATE_KEYS, GATE_LOAD_RULES
    from terracotta_general.policy_tree import vocabulary as tree
    need_rule = {f"{c}/{ly}" for c in ("accept", "refuse") for ly in ("unit", "git")}
    return {
        "rule": {r: need_rule - ({f"{c}/git" for c in ("accept", "refuse")} if r in NOT_REACHABLE_VIA_GIT else set())
                 for r in RULES},
        "policy-key": {k: {"any"} for k in GATE_KEYS},
        "load-rejection": {r: {"refuse/any"} for r in GATE_LOAD_RULES},
        "event": {e: {"any"} for e in GATE_EVENTS},
        "tree-key": {k: {"any"} for k in tree()["key"]},  # ta-policy-tree 6.3: derived from the models
        "tree-rule": {r: {"refuse/any"} for r in tree()["rule"]},
    }


def gaps(vocab: dict[str, dict[str, set[str]]], marks: list[dict]) -> list[str]:
    """Plain-words problems: what is untested, and which markers name nothing."""
    have: dict[str, set[str]] = {}
    for m in marks:
        for i in m["ids"]:
            have.setdefault(i, set()).update({f"{m['case']}/{m['layer']}", f"{m['case']}/any", "any"})
    known = {i for ids in vocab.values() for i in ids}
    out = []
    for kind, ids in vocab.items():
        for i, need in ids.items():
            missing = sorted(n for n in need if n not in have.get(i, set()))
            if missing:
                out.append(f"{kind} {i!r} has no test for: {', '.join(missing)} (mark one with @pytest.mark.covers({i!r}, case=...))")
    out += [f"marker names {i!r}, which is not a gate rule, key, rejection or event (stale test?)"
            for i in sorted(set(have) - known)]
    return out
