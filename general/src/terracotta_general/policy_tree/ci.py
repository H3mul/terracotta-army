"""The two policy-repo CI rules that read the tree (ta-policy-tree 6.10, 6.11): `outcome` and `agent-paths`.

They live in the engine so the floor and the vocabulary exist once; ta-policy's workflows call `policy outcome` and `policy agent-paths`.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from terracotta_general.policy_tree.loader import Tree
from terracotta_general.policy_tree.models import CriticalRepo, PolicyRepo, StandardRepo


class Entry(BaseModel):
    """What the rules read of a workflow or app entry; every other key is somebody else's."""

    model_config = ConfigDict(extra="ignore")

    outcome: str = Field(default="none", description="`code`: the entry's runs write code, so every repo it names must be repo-onboarded. Default: `none`.")
    repo: str | None = Field(default=None, description="The one repo the entry works on. Default: none.")
    repos: list[str] = Field(default_factory=list, description="The repos the entry works on. Default: none.")


def pushable(tree: Tree) -> set[str]:
    """Repos an agent can push code to through a token: standard and critical files (the gate and the policy remote are not repo-onboarded in this sense)."""
    return {n for n, r in tree.repos.items() if isinstance(r, StandardRepo | CriticalRepo)}


def outcome_violations(tree: Tree, files: dict[str, str]) -> list[str]:
    """A1/A2: an entry with `outcome: code` may only name repos that have a push-tier file."""
    ok, bad = pushable(tree), []
    for name, text in sorted(files.items()):
        try:
            data = yaml.safe_load(text)
            e = Entry.model_validate(data) if isinstance(data, dict) else Entry()
        except (yaml.YAMLError, ValidationError) as err:
            bad.append(f"{name}: unreadable entry ({str(err).splitlines()[0]})")
            continue
        if e.outcome == "code":
            bad += [f"{name}: outcome code names {r}, which is not repo-onboarded" for r in [*([e.repo] if e.repo else []), *e.repos] if r.lower() not in ok]
    return bad


def agent_patterns(tree: Tree) -> list[str]:
    """The paths an agent PR on the policy remote may touch: the `policy` file's, else the default."""
    return next((r.paths for r in tree.repos.values() if isinstance(r, PolicyRepo)), PolicyRepo.model_validate({"schema": 1, "tier": "policy"}).paths)


def _ok(path: str, patterns: list[str]) -> bool:
    return any(path.startswith(p[:-2]) if p.endswith("/**") else path == p for p in patterns)


def path_violations(raw: str, patterns: list[str]) -> list[str]:
    """`git diff --raw -M` output: a rename counts its source too; symlinks and submodules are denied by type."""
    bad = []
    for line in raw.splitlines():
        meta, _, names = line.partition("\t")
        modes = meta.lstrip(":").split()[:2]
        paths = names.split("\t")
        bad += [f"{p}: outside the agent-writable paths" for p in paths if not _ok(p, patterns)]
        if {"120000", "160000"} & set(modes):
            bad.append(f"{paths[-1]}: symlinks and submodules are denied")
    return bad


def diff_raw(base: str, head: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", "diff", "--raw", "--no-abbrev", "-M", base, head], capture_output=True, text=True, check=True, cwd=cwd).stdout
