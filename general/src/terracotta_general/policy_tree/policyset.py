"""The compiled policy: a loaded tree plus the invariants that need the whole set (ta-policy-tree T2, T4).

Membership decides: a repo with no `GitRepo` document is denied everything. A member's grants and notify settings are the
`GitBroker` document's with the member's own laid over them key by key (`overlay`); the broker and the gate both ask only this class.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from terracotta_general.gate.validator import DEFAULT_TOKEN, Gate
from terracotta_general.policy import Code, Decision, parse_ttl
from terracotta_general.policy_tree.loader import Problem, Tree, TreeError, load_tree
from terracotta_general.policy_tree.models import (
    GitBroker,
    GitRepo,
    Grants,
    Notify,
    NotifyEvent,
    PushGrant,
    WorkspaceTool,
    overlay,
    path,
)

_DENY_ALL = GitBroker.model_validate({
    "schema": 1, "kind": "GitBroker", "metadata": {"name": "deny-all"},
    "grants": {"read": {"enabled": False, "ttl": "1m"},
               "push": {"enabled": False, "ci_read": False, "allowed_refs": [], "denied_refs": [], "allow_force": False, "allow_delete": False,
                        "limits": {"per_repo_per_day": 1, "per_day": 1, "max_concurrent": 1}}},
    "notify": {"events": []}})


def resolve(broker: GitBroker, repo: GitRepo | None) -> tuple[Grants, Notify]:
    """A repo's grants and notify settings: the GitBroker's, with the document's laid over them. `None`: a repo with no document (the defaults)."""
    return overlay(broker.grants, repo.grants if repo else None), overlay(broker.notify, repo.notify if repo else None)


def _gate(push: PushGrant) -> Gate:
    return Gate(allowed_refs=tuple(push.allowed_refs), denied_refs=tuple(push.denied_refs), allow_force=push.allow_force,
                allow_delete=push.allow_delete, paths=None if push.paths is None else tuple(push.paths))


def check_invariants(tree: Tree) -> list[Problem]:
    """T4. `name-once` and `repo-once` ran in the loader; what remains needs each member's resolved grants."""
    out: list[Problem] = []
    if tree.broker is None:
        return out
    for r in tree.repos.values():
        push = resolve(tree.broker, r)[0].push
        # the default branch is only known live: an exact entry is the one way to name it, so it needs a scope (`$default` is checked per push)
        exact = [x for x in push.allowed_refs if x != DEFAULT_TOKEN and not x.endswith("/**") and x not in push.denied_refs]
        if exact and push.paths is None:
            out.append(Problem(f"GitRepo {r.metadata.name}", path(PushGrant, "paths"),
                               f"{exact[0]!r} may be the default branch and the repo has no `paths`: an exact `allowed_refs` entry needs a path scope [default-needs-paths]"))
    return out


class PolicySet:
    def __init__(self, tree: Tree):
        broker, repos = (tree.broker, tree.repos) if tree.broker else (_DENY_ALL, {})  # no GitBroker: the family is off, members alone grant nothing (T12)
        if problems := check_invariants(Tree(broker, repos)):
            raise TreeError(problems)
        self.broker: GitBroker = broker
        self.repos: dict[str, GitRepo] = repos
        self.tools: dict[str, WorkspaceTool] = tree.tools
        self.release: str | None = None  # set by the source that loaded it

    @classmethod
    def load(cls, directory: str | Path) -> PolicySet:
        return cls(load_tree(directory))

    @classmethod
    def deny_all(cls) -> PolicySet:
        """No members and every default off: what runs until a policy loads, and what a tree with no GitBroker is."""
        return cls(Tree(_DENY_ALL, {}))


    def version(self) -> str | None:
        return self.release

    def model_dump_json(self) -> str:
        """What `digest` hashes: every document, so any change is a change."""
        return json.dumps({"broker": self.broker.model_dump(mode="json"), "repos": {n: r.model_dump(mode="json") for n, r in sorted(self.repos.items())},
                           "tools": {n: t.model_dump(mode="json") for n, t in sorted(self.tools.items())}}, sort_keys=True)

    # --- per repo: membership, then the resolved settings ---
    def workspace_tools(self) -> list[dict[str, Any]]:
        """What `GET /v1/workspace-tools` serves: each approved extra tool as a mise spec, an exact version and its checksums."""
        return [{"name": t.metadata.name, "spec": t.pin.spec, "version": t.pin.version, "sha256": dict(sorted(t.pin.sha256.items()))}
                for _, t in sorted(self.tools.items())]

    def member(self, repo: str) -> GitRepo | None:
        return self.repos.get(repo.lower())

    def grants(self, repo: str) -> Grants | None:
        """The member's resolved grants, or None for a repo with no document."""
        return None if (r := self.member(repo)) is None else resolve(self.broker, r)[0]

    def notify(self, repo: str) -> Notify:
        return resolve(self.broker, self.member(repo))[1]

    def decide_read(self, repo: str) -> Decision:
        """May the sandbox read `repo` (owner/name)? On success `ttl` is the lifetime of the token the broker mints."""
        g = self.grants(repo)
        if g is None:
            return Decision(False, "no GitRepo document names it: membership is explicit", Code.NOT_LISTED)
        if not g.read.enabled:
            return Decision(False, "its GitRepo document switches `read` off", Code.DENIED)
        return Decision(True, "a member with read enabled", Code.ALLOWED, parse_ttl(g.read.ttl))

    def gate_eligible(self, repo: str) -> Decision:
        """Does the git gate serve `repo`? (A member whose `push` is enabled; nothing at GitHub is read.)"""
        g = self.grants(repo)
        if g is None:
            return Decision(False, "no GitRepo document names it: membership is explicit", Code.NOT_LISTED)
        if not g.push.enabled:
            return Decision(False, "its GitRepo document switches `push` off", Code.DENIED)
        return Decision(True, "a member with push enabled", Code.ALLOWED)

    def gate(self, repo: str) -> Gate:
        """The resolved gate policy for `repo`. A repo with no document gets the GitBroker's defaults (the gate still refuses it at `gate_eligible`)."""
        return _gate(resolve(self.broker, self.member(repo))[0].push)

    def notify_on(self, repo: str, event: NotifyEvent) -> bool:
        return event in self.notify(repo).events

    def notify_channel(self, repo: str) -> str:
        """The chat channel for this repo's pull-request links, or "" for the controller's default."""
        return self.notify(repo).channel or ""

    def ci_read(self, repo: str) -> bool:
        return resolve(self.broker, self.member(repo))[0].push.ci_read

    def ci_read_any(self) -> bool:
        """Does any push token need the checks and runs permissions? (What the Pusher App must be granted.)"""
        return self.broker.grants.push.ci_read or any(self.ci_read(n) for n in self.repos)

    def per_repo_per_day(self, repo: str) -> int:
        return resolve(self.broker, self.member(repo))[0].push.limits.per_repo_per_day

    @property
    def per_day(self) -> int:
        return self.broker.grants.push.limits.per_day

    @property
    def max_concurrent(self) -> int:
        return self.broker.grants.push.limits.max_concurrent
