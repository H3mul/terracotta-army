"""G1/G12: the gate's refusal rules, as a table of named rules and one pure check.

The rule set is the ruleset profile's, no more: only refs under the namespace (`ta/**`) may be created,
updated, force-pushed or deleted. A push is all or nothing: one refused ref refuses the whole push. The
check is stricter than git on ref spelling (an ASCII whitelist), never looser. Each rule id is named by
tests (G13) and reported in the `remote:` line and the audit record.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from terracotta_general.policy import NAMESPACE

RULES: dict[str, str] = {
    "no-commands": "a push with no ref commands",
    "bad-sha": "an old or new value that is not a full hex object id, or ids of different lengths",
    "duplicate-ref": "the same ref twice in one push",
    "ref-charset": "a ref with characters outside the allowed ASCII set, or empty",
    "ref-format": "a ref git would refuse to name: `//`, a leading `.` or trailing `.`/`.lock` in a component, `@{`",
    "no-dotdot": "a `..` anywhere in the ref",
    "no-tags": "any ref under refs/tags/",
    "no-oddball-refs": "any ref outside refs/heads/ (notes, pull, remotes, HEAD, ...)",
    "ns-only": "a branch outside the namespace, which includes the default branch",
}

ZERO = {"0" * 40, "0" * 64}
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_CHARS = re.compile(r"[A-Za-z0-9._/+=,@-]+")


@dataclass(frozen=True)
class RefUpdate:
    old: str
    new: str
    ref: str

    @property
    def deletes(self) -> bool:
        return self.new in ZERO

    @property
    def creates(self) -> bool:
        return self.old in ZERO


@dataclass(frozen=True)
class Verdict:
    ok: bool
    rule: str = ""
    reason: str = ""


OK = Verdict(True)


def _refuse(rule: str, ref: str) -> Verdict:
    return Verdict(False, rule, f"{RULES[rule]}: {ref[:120]!r}")


def _ref_rule(ref: str, prefix: str) -> str | None:
    """The id of the first rule `ref` breaks, or None. Order matters: spelling first, then where it points."""
    if not ref or not _CHARS.fullmatch(ref):
        return "ref-charset"
    if ".." in ref:
        return "no-dotdot"
    parts = ref.split("/")
    if ("" in parts or "@{" in ref or ref.endswith(".")
            or any(p.startswith(".") or p.endswith(".lock") for p in parts)):
        return "ref-format"
    if ref.startswith("refs/tags/"):
        return "no-tags"
    if not ref.startswith("refs/heads/"):
        return "no-oddball-refs"
    if not ref.startswith(prefix):
        return "ns-only"
    return None


def check(updates: Sequence[RefUpdate], namespace: str = "ta/**") -> Verdict:
    if not NAMESPACE.fullmatch(namespace):
        raise ValueError(f"namespace must be a directory prefix such as ta/**: {namespace!r}")
    prefix = "refs/heads/" + namespace[:-2]  # `ta/**` -> `refs/heads/ta/`
    if not updates:
        return Verdict(False, "no-commands", RULES["no-commands"])
    seen: set[str] = set()
    for u in updates:
        if not (_SHA.fullmatch(u.old) and _SHA.fullmatch(u.new)) or len(u.old) != len(u.new):
            return _refuse("bad-sha", u.ref)
        if u.ref in seen:
            return _refuse("duplicate-ref", u.ref)
        seen.add(u.ref)
        if (rule := _ref_rule(u.ref, prefix)):
            return _refuse(rule, u.ref)
    return OK
