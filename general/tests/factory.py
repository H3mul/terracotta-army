"""Typed policy builders for tests (ta-policy-tree 6.8): a root and repo files as dicts, validated by the real models."""

from __future__ import annotations

from typing import Any

from pydantic import TypeAdapter

from terracotta_general.policy_tree.loader import Tree
from terracotta_general.policy_tree.models import RepoFile, Root
from terracotta_general.policy_tree.policyset import PolicySet

_GATE = {"defaults": {"refs": ["ta/**"], "protected": ["$default"], "force": False, "delete": False}}
_REPO = TypeAdapter(RepoFile)


def policy_set(root: dict[str, Any] | None = None, **repos: dict[str, Any]) -> PolicySet:
    """`policy_set({"deny": [...]}, **{"octo/a": {"tier": "standard"}})`: keys of `repos` are `owner/repo` names."""
    r = Root.model_validate({"schema": 1, "gate": _GATE, **(root or {})})
    return PolicySet(Tree(r, {n: _REPO.validate_python({"schema": 1, **f}) for n, f in repos.items()}))
