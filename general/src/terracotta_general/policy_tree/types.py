"""Validated string types of the policy tree: ref patterns, path scopes, protected-ref patterns (ta-git-gate G16)."""

from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator

from terracotta_general.gate.validator import _ref_rule

DEFAULT_TOKEN = "$default"  # in `protected` only: the repo's live default branch
_BAD_PATH_CHARS = set("\\*?[]") | {chr(c) for c in range(32)} | {chr(127)}


class RuleError(ValueError):
    """A load refusal that names its rule id, so tests and the coverage lint can find it."""

    def __init__(self, rule: str, msg: str):
        super().__init__(f"{msg} [{rule}]")
        self.rule = rule


def _ref(v: str, *, allow_default: bool) -> str:
    if v == DEFAULT_TOKEN:
        if not allow_default:
            raise RuleError("ref-grammar", f"{v!r} is only valid in `protected`")
        return v
    name = v.removesuffix("/**")
    if not name or v != v.strip() or any(c in name for c in "*?[]{}$") or name.startswith(("refs/", "/")):
        raise RuleError("ref-grammar", f"{v!r} is not a branch name or a `dir/**` prefix (no tags, no refs/ spelling, no other wildcards)")
    if (rule := _ref_rule("refs/heads/" + name, "refs/heads/")):
        raise RuleError("ref-grammar", f"{v!r} is not a valid branch name ({rule})")
    return v


def _path(v: str) -> str:
    body = v.removesuffix("/")
    parts = body.split("/")
    if (not body or v.startswith("/") or any(c in _BAD_PATH_CHARS for c in v)
            or any(p in ("", ".", "..") or p.startswith(".git") for p in parts)):
        raise RuleError("path-grammar", f"{v!r} is not an exact file or a `dir/` prefix (no `..`, `.git*`, wildcards or absolute paths)")
    return v


def matches_ref(pattern: str, name: str) -> bool:
    """Does branch `name` (short form) match `pattern`? `dir/**` needs at least one more component."""
    return name.startswith(pattern[:-2]) and len(name) > len(pattern) - 2 if pattern.endswith("/**") else name == pattern


def matches_path(scope: str, path: str) -> bool:
    return path.startswith(scope) if scope.endswith("/") else path == scope


Ref = Annotated[str, AfterValidator(lambda v: _ref(v, allow_default=False))]
ProtectedRef = Annotated[str, AfterValidator(lambda v: _ref(v, allow_default=True))]
PathScope = Annotated[str, AfterValidator(_path)]
