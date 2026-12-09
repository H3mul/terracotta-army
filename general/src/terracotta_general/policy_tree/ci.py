"""The policy-repo CI rule that reads the tree (ta-policy-tree 6.11): `outcome`.

It lives in the engine so the vocabulary exists once; ta-policy's workflows call `policy outcome`. (`agent-paths` retired with the
policy remote: a policy repo that agents may reach is a `GitRepo` document with `paths`, enforced by the gate.)
"""

from __future__ import annotations

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from terracotta_general.policy_tree.loader import Tree
from terracotta_general.policy_tree.policyset import resolve


class Entry(BaseModel):
    """What the rules read of a workflow or app entry; every other key is somebody else's."""

    model_config = ConfigDict(extra="ignore")

    outcome: str = Field(default="none", description="`code`: the entry's runs write code, so every repo it names must be repo-onboarded. Default: `none`.")
    repo: str | None = Field(default=None, description="The one repo the entry works on. Default: none.")
    repos: list[str] = Field(default_factory=list, description="The repos the entry works on. Default: none.")


def pushable(tree: Tree) -> set[str]:
    """Repos an agent can push code to: members whose resolved `push` is enabled."""
    if tree.broker is None:  # no GitBroker: the family is off
        return set()
    return {n for n, r in tree.repos.items() if resolve(tree.broker, r)[0].push.enabled}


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
            bad += [f"{name}: outcome code names {r}, which is not a member with push enabled" for r in [*([e.repo] if e.repo else []), *e.repos] if r.lower() not in ok]
    return bad
