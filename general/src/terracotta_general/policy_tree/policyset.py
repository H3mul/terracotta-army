"""The compiled policy: a loaded tree plus the invariants that need the whole set (ta-policy-tree T4).

It answers the same questions the single-file `Policy` does, from per-repo indexes: the tier of a repo is the kind of its file.
"""

from __future__ import annotations

import copy
import fnmatch
import json
from collections.abc import Callable
from pathlib import Path

from terracotta_general.gate.validator import DEFAULT_TOKEN, Gate
from terracotta_general.policy import (
    Apps,
    Code,
    Decision,
    Level,
    Limits,
    Profile,
    Read,
    Tier,
    _hits,
    parse_ttl,
)
from terracotta_general.policy_tree.loader import Problem, Tree, TreeError, load_tree
from terracotta_general.policy_tree.models import (
    CriticalRepo,
    GateRepo,
    PolicyRepo,
    Root,
    StandardRepo,
    path,
)


def resolve_gate(root: Root, repo: GateRepo | None) -> Gate:
    """The repo's gate policy: the root `defaults` with the repo file laid over them, key by key (G15, G16). `None`: a repo with no file."""
    d = root.gate.defaults
    refs, protected, paths = (repo.refs if repo else None) or d.refs, (repo.protected if repo else None) or d.protected, (repo.paths if repo else None) or d.paths
    force, delete = (d.force if repo is None or repo.force is None else repo.force), (d.delete if repo is None or repo.delete is None else repo.delete)
    return Gate(refs=tuple(refs), protected=tuple(protected), force=force, delete=delete, paths=None if paths is None else tuple(paths))


def check_invariants(tree: Tree) -> list[Problem]:
    """T4. A file has one tier, so the old 'in two lists' rules cannot happen; these remain."""
    root, out = tree.root, []
    crit = sorted(n for n, r in tree.repos.items() if isinstance(r, CriticalRepo))
    for pat in root.push.ci_merge:
        if hit := [c for c in crit if fnmatch.fnmatchcase(c, pat.lower())]:
            out.append(Problem("broker.yaml", path(Root, "push.ci_merge"), f"{pat!r} matches the critical repo {hit[0]}: CI never merges a critical repo [ci-merge-critical]"))
    for n, r in tree.repos.items():
        if isinstance(r, GateRepo) and (d := _hits(root.deny + root.push.deny, n)):
            out.append(Problem(f"repos/{n}.yaml", "tier", f"a gate repo matched by the deny pattern {d[0]!r}: the gate is the only barrier [gate-denied]"))
    for n, r in tree.repos.items():
        if isinstance(r, GateRepo):
            g = resolve_gate(tree.root, r)
            if (bad := [x for x in g.refs if g.paths is None and any(x == p for p in g.protected if p != DEFAULT_TOKEN)]):
                out.append(Problem(f"repos/{n}.yaml", "refs", f"{bad[0]!r} is protected and the repo has no `paths`: a protected branch opens only with a path scope [protected-needs-paths]"))
    if len(pol := [n for n, r in tree.repos.items() if isinstance(r, PolicyRepo)]) > 1:
        out.append(Problem(f"repos/{pol[1]}.yaml", "tier", f"{pol[0]} is already the policy remote: there is one [policy-once]"))
    return out


class PolicySet:
    def __init__(self, tree: Tree):
        if problems := check_invariants(tree):
            raise TreeError(problems)
        self.root, self.repos = tree.root, tree.repos
        self.release: str | None = None  # set by the source that loaded it
        self.critical = frozenset(n for n, r in self.repos.items() if isinstance(r, CriticalRepo))
        self._installed: Callable[[str], bool] | None = None

    @classmethod
    def load(cls, directory: str | Path) -> PolicySet:
        return cls(load_tree(directory))

    def bind(self, installed: Callable[[str], bool]) -> PolicySet:
        """A copy that can see which repos the Apps are installed on (what `implied` is checked against)."""
        p = copy.copy(self)
        p._installed = installed
        return p

    # --- the surface both policy kinds share, so callers do not care which one the deployment runs ---
    @property
    def github_apps(self) -> Apps:
        return self.root.github_apps

    @property
    def read(self) -> Read:
        return self.root.read

    @property
    def limits(self) -> Limits:
        return self.root.limits

    @property
    def profile(self) -> Profile:
        return self.root.push.profile

    @property
    def per_day(self) -> int:
        return self.root.push.per_day

    @property
    def max_concurrent(self) -> int:
        return self.root.push.max_concurrent

    def ci_read_any(self) -> bool:
        """Does any push token need the checks and runs permissions? (What the Pusher App must be granted.)"""
        return self.root.push.ci_read or any(getattr(r, "ci_read", None) for r in self.repos.values())

    def static_workflows(self, repo: str) -> list[str]:
        rf = self.repos.get(repo.lower())
        return rf.static_workflows if isinstance(rf, CriticalRepo) else []

    def version(self) -> str | None:
        return self.release

    def model_dump_json(self) -> str:
        """What `digest` hashes: the whole tree, so any file change is a change."""
        return json.dumps({"root": self.root.model_dump(mode="json"), "repos": {n: r.model_dump(mode="json") for n, r in sorted(self.repos.items())}}, sort_keys=True)

    def is_critical(self, repo: str) -> bool:
        return repo.lower() in self.critical

    def _denied(self, repo: str) -> list[str]:
        return _hits(self.root.push.deny + self.root.deny + self.root.read.standing.deny, repo)

    def _allow_hits(self, patterns: list[str], repo: str) -> list[str]:
        hits = _hits(patterns, repo)
        if self.is_critical(repo):  # a critical repo needs its own name in the list, not a wildcard
            hits = [h for h in hits if not any(c in h for c in "*?[")]
        return hits

    def ci_merge(self, repo: str) -> bool:
        return bool(_hits(self.root.push.ci_merge, repo.lower()))

    def decide(self, repo: str, level: Level) -> Decision:
        """Is `repo` (owner/name) permitted at `level`? `reason` is a plain-words trace."""
        repo, level = repo.lower(), Level(level)
        rf, rd = self.repos.get(repo), self.root.read
        if level is Level.READ:
            if self.decide(repo, Level.STANDING).allowed:
                return Decision(False, "already readable: it is on the standing allowlist", Code.ALREADY_READABLE)
            allow = rd.adhoc.allow
        else:
            allow = rd.standing.allow
        if d := _hits(rd.standing.deny, repo):
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        if level is Level.STANDING and rf is not None and rf.standing is not None:
            a = [f"repos/{repo}.yaml"] if rf.standing else []  # the repo's own `standing` replaces the root rules, `implied` included
            implied = False
        else:
            a, implied = self._allow_hits(allow, repo), level is Level.STANDING and rd.implied
        if not a and implied and not self.is_critical(repo) and self._installed is not None and self._installed(repo):
            a = ["implied"]
        if not a:
            crit = self.is_critical(repo)
            return Decision(False, f"no {level} allow pattern matches" + (" (critical repo: needs an explicit entry, not a wildcard)" if crit else ""),
                            Code.CRITICAL_NEEDS_ENTRY if crit else Code.NOT_LISTED)
        why = "implied by the reader App installation" if a == ["implied"] else f"allowed by {a[0]!r}"
        if level is Level.READ:
            cap = parse_ttl(rd.adhoc.max_ttl)
            return Decision(True, why, Code.ALLOWED, cap, cap)
        return Decision(True, why, Code.ALLOWED)

    def push_eligible(self, repo: str) -> Decision:
        """May the unattended push tier serve `repo`? (Whether it is confined is checked at GitHub, per mint.)"""
        repo = repo.lower()
        if d := self._denied(repo):
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        rf = self.repos.get(repo)
        if isinstance(rf, PolicyRepo):
            return Decision(True, "the policy remote, path-restricted (tier policy)", Code.ALLOWED)
        if isinstance(rf, CriticalRepo):
            return Decision(True, "tier critical", Code.ALLOWED)
        if isinstance(rf, StandardRepo):
            return Decision(True, "tier standard", Code.ALLOWED)
        return Decision(False, "no repo file with tier standard, critical or policy", Code.NOT_LISTED)

    def gate_eligible(self, repo: str) -> Decision:
        """Is `repo` served by the git gate? (Whether it is private is checked at GitHub, per request.) Never a token tier."""
        repo = repo.lower()
        if d := self._denied(repo):
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        if isinstance(self.repos.get(repo), GateRepo):
            return Decision(True, "tier gate", Code.ALLOWED)
        return Decision(False, "no repo file with tier gate", Code.NOT_LISTED)

    def gate(self, repo: str) -> Gate:
        """The resolved gate policy for `repo`: its file over the root defaults. A repo without a gate file gets the defaults (the gate still refuses it at `gate_eligible`)."""
        rf = self.repos.get(repo.lower())
        return resolve_gate(self.root, rf if isinstance(rf, GateRepo) else None)

    def push_kind(self, repo: str) -> Tier:
        """STANDARD, CRITICAL or POLICY: which confinement profile `repo` must meet to get a push token."""
        rf = self.repos.get(repo.lower())
        return Tier.POLICY if isinstance(rf, PolicyRepo) else Tier.CRITICAL if isinstance(rf, CriticalRepo) else Tier.STANDARD

    def notify_channel(self, repo: str) -> str:
        """The chat channel for this repo's pull-request links, or "" for the controller's default."""
        return next((r.channel for r in self.root.notify.routes if _hits(r.repos, repo.lower())), "")

    def ci_accepted(self, repo: str) -> bool:
        rf = self.repos.get(repo.lower())
        return self.root.push.profile.ci == "accepted" or (isinstance(rf, StandardRepo) and rf.accept_ci)

    def ci_read(self, repo: str) -> bool:
        """Do push tokens for `repo` also read checks and runs? The repo file's value, else the root's."""
        rf = self.repos.get(repo.lower())
        v = getattr(rf, "ci_read", None)
        return self.root.push.ci_read if v is None else v

    def per_repo_per_day(self, repo: str) -> int:
        rf = self.repos.get(repo.lower())
        v = getattr(rf, "per_repo_per_day", None)
        return self.root.push.per_repo_per_day if v is None else v

    def adhoc_permitted(self, repo: str) -> bool:
        """Is an existing ad hoc read grant still allowed? (`decide` refuses repos now on the standing list.)"""
        repo = repo.lower()
        return bool(self._allow_hits(self.root.read.adhoc.allow, repo)) and not _hits(self.root.read.standing.deny, repo)

    def clamp_ttl(self, level: Level, requested: str | None, repo: str) -> int:
        """TTL in seconds: the default if none requested, else capped by policy."""
        d = self.decide(repo, level)
        if not d.allowed:
            raise PermissionError(d.reason)
        assert d.ttl_default is not None and d.ttl_max is not None  # set for every allowed read
        return d.ttl_default if not requested else min(parse_ttl(requested), d.ttl_max)
