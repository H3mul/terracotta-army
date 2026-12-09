"""Typed policy builders for tests (ta-policy-tree 6.8): a `GitBroker` and `GitRepo` documents as dicts, validated by the real models."""

from __future__ import annotations

import copy
from typing import Any

from terracotta_general.policy_tree.loader import Tree
from terracotta_general.policy_tree.models import GitBroker, GitRepo
from terracotta_general.policy_tree.policyset import PolicySet

BROKER: dict[str, Any] = {
    "schema": 1, "kind": "GitBroker", "metadata": {"name": "default"},
    "grants": {"read": {"enabled": True, "ttl": "30m"},
               "push": {"enabled": True, "ci_read": False, "allowed_refs": ["ta/**"], "denied_refs": ["$default"], "allow_force": False, "allow_delete": False,
                        "limits": {"per_repo_per_day": 100, "per_day": 1000, "max_concurrent": 10}}},
    "notify": {"events": ["pr_open", "pr_stalled"]},
}


def merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    """`over` laid over `base`, dicts key by key, anything else replaced (what the loader's overlay does, for building documents)."""
    out = copy.deepcopy(base)
    for k, v in over.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def repo_doc(name: str, fields: dict[str, Any] | None = None) -> dict[str, Any]:
    """The `GitRepo` document for `owner/name`: a bare one unless `fields` add `grants`, `notify`, `project`, `metadata`."""
    return merge({"schema": 1, "kind": "GitRepo", "metadata": {"name": name.replace("/", "-")}, "repo": f"github.com/{name}"}, fields or {})


def policy_set(broker: dict[str, Any] | None = None, **repos: dict[str, Any]) -> PolicySet:
    """`policy_set({"grants": {...}}, **{"octo/a": {"grants": {...}}})`: `broker` is laid over the test defaults; keys of `repos` are `owner/name`."""
    return PolicySet(Tree(GitBroker.model_validate(merge(BROKER, broker or {})), {n: GitRepo.model_validate(repo_doc(n, f)) for n, f in repos.items()}))


def write_tree(directory: Any, broker: dict[str, Any] | None = None, **repos: dict[str, Any]) -> Any:
    """Write a policy tree (`brokers/git.yaml`, `repos/<owner>-<name>.yaml`) under `directory` and return it, for code that loads from disk."""
    from pathlib import Path

    import yaml
    d = Path(directory)
    (d / "repos").mkdir(parents=True, exist_ok=True)
    (d / "brokers").mkdir(parents=True, exist_ok=True)
    (d / "brokers" / "git.yaml").write_text(yaml.safe_dump(merge(BROKER, broker or {})))
    for n, f in repos.items():
        (d / "repos" / (n.replace("/", "-") + ".yaml")).write_text(yaml.safe_dump(repo_doc(n, f)))
    return d
