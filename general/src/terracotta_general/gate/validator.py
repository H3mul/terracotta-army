"""G1/G12/G16: the gate's refusal rules, as a table of named rules and one pure check.

With no gate policy the rule set is the ruleset profile's: only refs under the namespace (`ta/**`) may be created,
updated, force-pushed or deleted. A `Gate` widens that per repo (G16): other exact branches or prefixes, protected refs,
a path scope. A push is all or nothing: one refused ref refuses the whole push. The check is stricter than git on ref
spelling (an ASCII whitelist), never looser. The rules that need git (commit contents, ancestry) live in `scope.py`.
Each rule id is named by tests (G13) and reported in the `remote:` line and the audit record.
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
    "ref-allowed": "a branch no `refs` entry of the repo's gate policy lists (by default: outside `ta/**`, which includes the default branch)",
    "protected-ref": "a protected branch that no exact `refs` entry with `paths` opens, or the creation of one",
    "no-delete-protected": "deleting a protected branch, whatever `delete` says",
    "no-delete": "deleting a branch when the repo's gate policy says `delete: false`",
    "no-force": "a non-fast-forward update when the repo's gate policy says `force: false`",
    "ff-only-protected": "a push to a protected branch that does not fast-forward its current head",
    "no-merge-protected": "a merge commit pushed to a protected branch",
    "path-scope": "a commit in the push that changes a path outside the repo's `paths` (a rename counts both sides; a merge counts what it adds over every parent)",
    "special-entry": "inside `paths`: a symlink, a submodule entry, or a changed path with a `.git*` component",
    "size-per-push": "more than MAX_COMMITS new commits or MAX_PATHS changed paths in one push",
}

MAX_COMMITS = 500
MAX_PATHS = 20000
DEFAULT_TOKEN = "$default"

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


def matches_ref(pattern: str, name: str) -> bool:
    """Does branch `name` (short form) match `pattern`? `dir/**` needs at least one more component."""
    return name.startswith(pattern[:-2]) and len(name) > len(pattern) - 2 if pattern.endswith("/**") else name == pattern


def matches_path(scope: str, path: str) -> bool:
    return path.startswith(scope) if scope.endswith("/") else path == scope


@dataclass(frozen=True)
class Gate:
    """One repo's resolved gate policy (G16): the root defaults with the repo file laid over them, key by key."""

    refs: tuple[str, ...] = ("ta/**",)
    protected: tuple[str, ...] = ()
    force: bool = True
    delete: bool = True
    paths: tuple[str, ...] | None = None  # None: the whole repo

    @classmethod
    def namespace(cls, ns: str) -> Gate:
        """The pre-G16 profile: the namespace and nothing else (`ns` is `dir/**`)."""
        if not NAMESPACE.fullmatch(ns):
            raise ValueError(f"namespace must be a directory prefix such as ta/**: {ns!r}")
        return cls(refs=(ns,))

    def is_protected(self, name: str, default_branch: str | None) -> bool:
        return any((default_branch is not None and name == default_branch) if p == DEFAULT_TOKEN else matches_ref(p, name) for p in self.protected)


@dataclass(frozen=True)
class Verdict:
    ok: bool
    rule: str = ""
    reason: str = ""
    entries: tuple[tuple[str, str], ...] = ()  # (ref, the `refs` entry that let it through), for the audit record



def _refuse(rule: str, ref: str) -> Verdict:
    return Verdict(False, rule, f"{RULES[rule]}: {ref[:120]!r}")


def _spelling(ref: str) -> str | None:
    """The id of the first spelling rule `ref` breaks, or None. Spelling first, then where it points."""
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
    return None


def _ref_rule(ref: str, prefix: str) -> str | None:
    """Spelling, then the namespace prefix (`refs/heads/ta/`): what the policy models use to vet a ref name."""
    return _spelling(ref) or (None if ref.startswith(prefix) else "ref-allowed")


def check(updates: Sequence[RefUpdate], gate: Gate = Gate(), default_branch: str | None = None) -> Verdict:
    """The pure rules. `default_branch` (the live one) resolves `$default` in `protected`; unknown while it is protected refuses everything."""
    if not updates:
        return Verdict(False, "no-commands", RULES["no-commands"])
    if DEFAULT_TOKEN in gate.protected and default_branch is None:
        return _refuse("protected-ref", "default branch unknown")
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    for u in updates:
        if not (_SHA.fullmatch(u.old) and _SHA.fullmatch(u.new)) or len(u.old) != len(u.new):
            return _refuse("bad-sha", u.ref)
        if u.ref in seen:
            return _refuse("duplicate-ref", u.ref)
        seen.add(u.ref)
        if (rule := _spelling(u.ref)):
            return _refuse(rule, u.ref)
        name = u.ref.removeprefix("refs/heads/")
        if gate.is_protected(name, default_branch):
            if not (name in gate.refs and gate.paths) or u.creates:  # a glob never opens a protected ref; the operator makes the first commit
                return _refuse("protected-ref", u.ref)
            if u.deletes:
                return _refuse("no-delete-protected", u.ref)
            entries.append((u.ref, name))
            continue
        if not (entry := next((p for p in gate.refs if matches_ref(p, name)), None)):
            return _refuse("ref-allowed", u.ref)
        if u.deletes and not gate.delete:
            return _refuse("no-delete", u.ref)
        entries.append((u.ref, entry))
    return Verdict(True, entries=tuple(entries))
