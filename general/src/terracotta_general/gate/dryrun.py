"""The policy half of a push, answered without pushing (ta-git-gate 7.13): the same pure `check` the gate runs, plus the path scope.

It cannot see commit contents, so it answers the policy question only: a rename out of scope or a symlink (`path-scope` on
renames, `special-entry`) is still caught by the gate, which stays the enforcer.
"""

from __future__ import annotations

from collections.abc import Sequence

from terracotta_general.gate.validator import RULES, Gate, RefUpdate, Verdict, check, matches_path

OLD, NEW, GONE = "1" * 40, "2" * 40, "0" * 40  # stand-ins: the gate's pure rules look at the shape, not the object


def dry_run(gate: Gate, ref: str, default_branch: str, paths: Sequence[str] = (), force: bool = False, delete: bool = False) -> Verdict:
    update = RefUpdate(OLD, GONE if delete else NEW, f"refs/heads/{ref}")
    v = check([update], gate, default_branch)
    if not v.ok:
        return v
    if force and not delete and (ref == default_branch or not gate.allow_force):
        rule = "ff-only-default" if ref == default_branch else "no-force"
        return Verdict(False, rule, f"{RULES[rule]}: {ref!r}")
    if not delete and gate.paths is not None:
        for p in paths:
            if not any(matches_path(s, p) for s in gate.paths):
                return Verdict(False, "path-scope", f"{RULES['path-scope']}: {p[:120]!r}")
    return v
