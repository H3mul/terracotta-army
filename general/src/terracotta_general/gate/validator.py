"""G1/G12/G16: the gate's refusal rules, as a table of named rules and one pure check.

A `Gate` is one repo's resolved policy (G16): the branches it may touch (`allowed_refs` minus `denied_refs`), a path
scope, and whether non-default refs may be force-pushed or deleted. The live default branch has floors no policy key
lowers: it opens only through an exact entry or `$default` with a path scope, is fast-forward only, linear and never deleted. A push is all or nothing: one refused ref refuses the whole push. The check is stricter than git on ref
spelling (an ASCII whitelist), never looser. The rules that need git (commit contents, ancestry) live in `scope.py`.
Each rule id is named by tests (G13) and reported in the `remote:` line and the audit record.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

RULES: dict[str, str] = {
    "no-commands": "a push with no ref commands",
    "bad-sha": "an old or new value that is not a full hex object id, or ids of different lengths",
    "duplicate-ref": "the same ref twice in one push",
    "ref-charset": "a ref with characters outside the allowed ASCII set, or empty",
    "ref-format": "a ref git would refuse to name: `//`, a leading `.` or trailing `.`/`.lock` in a component, `@{`",
    "no-dotdot": "a `..` anywhere in the ref",
    "no-tags": "any ref under refs/tags/",
    "no-oddball-refs": "any ref outside refs/heads/ (notes, pull, remotes, HEAD, ...)",
    "ref-allowed": "a branch no `allowed_refs` entry of the repo's policy opens (a `dir/**` entry never opens the default branch), or a default branch that cannot be determined",
    "denied-ref": "a branch matched by an entry of the repo's `denied_refs`",
    "default-needs-paths": "a push to the live default branch on a repo with no `paths`",
    "no-delete-default": "deleting the default branch, whatever `allow_delete` says",
    "no-delete": "deleting a branch when the repo's policy says `allow_delete: false`",
    "no-force": "a non-fast-forward update when the repo's policy says `allow_force: false`",
    "ff-only-default": "a push to the default branch that does not fast-forward its current head, or creates it",
    "no-merge-default": "a merge commit pushed to the default branch",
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
    """One repo's resolved gate policy (G16): the GitBroker's grants with the repo's document laid over them, key by key."""

    allowed_refs: tuple[str, ...] = ("ta/**",)
    denied_refs: tuple[str, ...] = ()
    allow_force: bool = True
    allow_delete: bool = True
    paths: tuple[str, ...] | None = None  # None: the whole repo

    def uses_default(self) -> bool:
        return DEFAULT_TOKEN in self.allowed_refs or DEFAULT_TOKEN in self.denied_refs

    def is_denied(self, name: str, default_branch: str | None) -> bool:
        return any(_hit(p, name, default_branch) for p in self.denied_refs)

    def opens(self, name: str, default_branch: str | None) -> str | None:
        """The `allowed_refs` entry that opens `name`, or None. A `dir/**` entry never opens the default branch."""
        if name == default_branch:
            return next((p for p in self.allowed_refs if p in (name, DEFAULT_TOKEN)), None)
        return next((p for p in self.allowed_refs if _hit(p, name, default_branch)), None)


def _hit(pattern: str, name: str, default_branch: str | None) -> bool:
    return (default_branch is not None and name == default_branch) if pattern == DEFAULT_TOKEN else matches_ref(pattern, name)


@dataclass(frozen=True)
class Verdict:
    ok: bool
    rule: str = ""
    reason: str = ""
    entries: tuple[tuple[str, str], ...] = ()  # (ref, the `allowed_refs` entry that let it through), for the audit record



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
    """The pure rules. `default_branch` is the live one; while it is unknown nothing is accepted (fail closed)."""
    if not updates:
        return Verdict(False, "no-commands", RULES["no-commands"])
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
        if default_branch is None:
            return _refuse("ref-allowed", "default branch unknown")
        name = u.ref.removeprefix("refs/heads/")
        if gate.is_denied(name, default_branch):
            return _refuse("denied-ref", u.ref)
        if not (entry := gate.opens(name, default_branch)):
            return _refuse("ref-allowed", u.ref)
        if name == default_branch:
            if not gate.paths:
                return _refuse("default-needs-paths", u.ref)
            if u.creates:
                return _refuse("ff-only-default", u.ref)  # the operator makes the first commit
            if u.deletes:
                return _refuse("no-delete-default", u.ref)
        elif u.deletes and not gate.allow_delete:
            return _refuse("no-delete", u.ref)
        entries.append((u.ref, entry))
    return Verdict(True, entries=tuple(entries))
