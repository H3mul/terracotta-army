"""Policy model: which repos the sandbox may read or write, and for how long.

Matching is case-insensitive (GitHub names are) with fnmatch globs on `owner/repo`.
Deny always wins over allow.
"""

from __future__ import annotations

import fnmatch
import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

_TTL = re.compile(r"^(\d+)([smh])$")
_UNIT = {"s": 1, "m": 60, "h": 3600}


def parse_ttl(value: str) -> int:
    """`30m` -> 1800. Only s/m/h, positive, no compound forms."""
    m = _TTL.fullmatch(value.strip())
    if not m or int(m.group(1)) == 0:
        raise ValueError(f"not a duration: {value!r} (use e.g. 90s, 30m, 2h)")
    return int(m.group(1)) * _UNIT[m.group(2)]


class _UniqueKeys(yaml.SafeLoader):
    """SafeLoader that refuses a repeated mapping key: the last one would silently win."""


def _no_duplicates(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[object, object]:
    seen: set[object] = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=True)
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)
REMOVED_WRITE_KEYS = ("allow", "implied", "permissions", "max_ttl", "default_ttl")  # the approved write tier (D22)


if TYPE_CHECKING:
    from terracotta_general.gate.validator import Gate


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rule(_Strict):
    """Glob patterns on `owner/repo` (case-insensitive). Deny always wins over allow."""

    allow: list[str] = Field(default_factory=list, description="Patterns a repo must match to be allowed. Default: none, so nothing is allowed.")
    deny: list[str] = Field(default_factory=list, description="Patterns that refuse a repo even when an allow pattern matches. Default: none.")


class AdHoc(_Strict):
    """Time-limited read grants an operator may give on request."""

    allow: list[str] = Field(default_factory=list, description="Patterns of repos that may be granted ad hoc read. Default: none, so every ad hoc request is refused.")
    max_ttl: str = Field(default="8h", description="Longest ad hoc grant, as a number plus s, m or h (for example `30m`). A longer request is capped to this. Default: 8h.")


class Read(_Strict):
    """Who may read what. A critical repo is never matched by a wildcard allow: it needs an exact entry."""

    standing: Rule = Field(default_factory=Rule, description="Repos readable at all times. Default: none.")
    adhoc: AdHoc = Field(default_factory=AdHoc, description="Repos readable by a time-limited grant.")
    implied: bool = Field(default=False, description="When true, every repo the Reader App is installed on is standing-readable, minus deny patterns and critical repos. Default: false.")


NAMESPACE = re.compile(r"[a-z0-9][a-z0-9._-]*/\*\*")  # `ta/**`: a directory prefix, never a bare `**` or `*`


class Profile(_Strict):
    """What a repo must look like before the Pusher bot may be given a token (and what `harden` applies).

    The floor is in code, not here: the bot may write only inside `namespace` (never the default branch,
    tags or other refs) and no App, deploy key or bot may bypass the ruleset. The knobs below sit above it.
    """

    namespace: str = Field(default="ta/**", description="The only branch prefix the bot may write, written `dir/**`. Never a bare `*` or `**`. Default: `ta/**`.")
    bypass_admin: bool = Field(default=True, description="Whether the repo admin role may bypass the ruleset so the operator keeps working in the repo. Default: true.")
    bypass_mode: Literal["pull_request", "always"] = Field(default="pull_request", description="What onboarding writes for the admin bypass: `pull_request` (the same on every repo) or `always` (a per-repo opt-in). Default: pull_request.")
    ci: Literal["require-inert", "accepted"] = Field(default="require-inert", description="`require-inert`: workflows reachable from the namespace must hold no secrets; `accepted`: they may run with secrets. Default: require-inert.")


POLICY_PATHS = ["workflows/**", "apps/**", "capabilities/**"]
# What an agent PR on the policy remote may never touch (D22b). A listed path may not cover any of these.
POLICY_DENIED = ("deploy/broker.yaml", "policy/", "schema/", "ENGINE_REF", ".github/", "tools/", "hardening/", "tests/", "docs/", "risk.yaml", "routes/")


def _exact_repo(v: str, where: str) -> str:
    if any(c in v for c in "*?[]") or v.count("/") != 1 or v != v.strip():
        raise ValueError(f"{where} takes an exact owner/repo name, not a pattern: {v!r}")
    return v.lower()


def policy_paths_floor(v: list[str], where: str) -> list[str]:
    """Refuse a path an agent may never write on the policy remote (D22b); `where` names the key in the message."""
    for x in v:
        lit = re.split(r"[*?\[]", x, maxsplit=1)[0]
        if not x or x.startswith("/") or ".." in x.split("/") or any(d.startswith(lit) or (d.endswith("/") and lit.startswith(d)) for d in POLICY_DENIED):
            raise ValueError(f"{where}: {x!r} reaches a path agents may never write "
                             f"({', '.join(POLICY_DENIED)}) or is not a plain relative path")
    return v


class PolicyRemote(_Strict):
    """The policy remote in the push tier, path-restricted (D22b, ta-v1-scope-reset A4). The repo-side `agent-paths`
    check enforces `paths`; `confined()` requires that check on the repo."""

    repo: str = Field(description="Exact owner/repo of the policy remote. Required.")
    paths: list[str] = Field(default_factory=lambda: list(POLICY_PATHS), description="Paths an agent PR on the policy remote may touch. A path that reaches a never-writable path is refused [policy-paths-floor]. Default: workflows, apps and capabilities.")

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str) -> str:
        return _exact_repo(v, "write.push.policy.repo")

    @field_validator("paths")
    @classmethod
    def _floor(cls, v: list[str]) -> list[str]:
        return policy_paths_floor(v, "write.push.policy.paths")


# Why the loader refuses a `write.push.gate` entry (ta-git-gate G9). Each id is named by a test (G13).
GATE_LOAD_RULES = {
    "gate-exact": "an entry that is not one exact owner/repo",
    "gate-in-push-list": "a repo also in write.push.allow, write.push.critical or write.push.policy",
    "gate-critical": "a repo in the top-level critical set",
    "gate-denied": "a repo matched by a deny pattern",
}


# The policy keys that configure the gate. A new key (path scopes, modes, ...) is added here and gets a test (G13).
GATE_KEYS = {"write.push.gate": "the exact private repos the git gate serves"}


def _gate_err(rule: str, msg: str) -> ValueError:
    return ValueError(f"{msg} [{rule}]")


class Push(_Strict):
    """The unattended tier: the Pusher App mints a 1h repo-scoped token, only for a confined repo."""

    allow: list[str] = Field(default_factory=list)
    critical: list[str] = Field(default_factory=list)  # exact repos on the critical profile (D20): admin bypass in PR mode only, static-only CI
    static_workflows: dict[str, list[str]] = Field(default_factory=dict)  # critical repo -> workflow files that are static (lint, schema, dry run)
    policy: PolicyRemote | None = None
    gate: list[str] = Field(default_factory=list)  # exact private repos served by the git gate instead of rulesets (ta-git-gate)
    ci_merge: list[str] = Field(default_factory=list)  # repo patterns whose spec PRs a CI workflow merges (ta-spec-submissions): only switches chat notices
    deny: list[str] = Field(default_factory=list)
    accept_ci: list[str] = Field(default_factory=list)  # repos where CI exposure on the namespace is the operator's decision
    per_repo_per_day: int = Field(default=24, ge=1)
    per_day: int = Field(default=100, ge=1)
    max_concurrent: int = Field(default=4, ge=1)
    ci_read: bool = False  # push tokens also read checks, Actions runs and statuses (the App must have those read permissions)
    profile: Profile = Field(default_factory=Profile)

    @field_validator("allow")
    @classmethod
    def _exact_names(cls, v: list[str]) -> list[str]:
        """Each entry is one repo, verbatim: being listed is the operator's attestation that onboarding checked it."""
        if bad := [x for x in v if any(c in x for c in "*?[]") or x.count("/") != 1]:
            raise ValueError(f"write.push.allow takes exact owner/repo names, not patterns: {bad[0]!r}")
        return v

    @field_validator("critical")
    @classmethod
    def _critical_exact(cls, v: list[str]) -> list[str]:
        return [_exact_repo(x, "write.push.critical") for x in v]

    @field_validator("gate")
    @classmethod
    def _gate_exact(cls, v: list[str]) -> list[str]:
        try:
            return [_exact_repo(x, "write.push.gate") for x in v]
        except ValueError as e:
            raise _gate_err("gate-exact", str(e)) from None

    @model_validator(mode="after")
    def _gate_rules(self) -> Push:
        other = {x.lower() for x in self.allow} | set(self.critical) | ({self.policy.repo} if self.policy else set())
        if (bad := [r for r in self.gate if r in other]):
            raise _gate_err("gate-in-push-list", f"{bad[0]} is in write.push.gate and in write.push.allow, critical or policy: "
                            "list it once; a gate repo has no ruleset and gets no token")
        return self

    @model_validator(mode="after")
    def _critical_rules(self) -> Push:
        crit = set(self.critical)
        both = crit & {x.lower() for x in self.allow}
        if both:
            raise ValueError(f"{min(both)} is in both write.push.allow and write.push.critical: list it once, under critical")
        if (bad := [r for r in self.accept_ci if r.lower() in crit]):
            raise ValueError(f"write.push.accept_ci cannot name a critical repo ({bad[0]}): critical CI is static-only, no exceptions")
        if (bad := [r for r in self.static_workflows if r.lower() not in crit]):
            raise ValueError(f"write.push.static_workflows names {bad[0]}, which is not in write.push.critical")
        if self.policy is not None:
            pr = self.policy.repo
            if pr in crit or pr in {x.lower() for x in self.allow}:
                raise ValueError(f"the policy remote {pr} is listed in write.push.allow or critical: it has its own `policy` entry only")
        return self


class Write(_Strict):
    deny: list[str] = Field(default_factory=list)  # refuses a repo for the push tier (and says so, D22)
    push: Push = Field(default_factory=Push)


class NotifyRoute(_Strict):
    """One chat route for pull-request links."""

    repos: list[str] = Field(description="Repo patterns whose pull-request links go to `channel`. Required.")
    channel: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$", description="A Mattermost channel name the controller's bot is in. Required.")


class Notify(_Strict):
    """Where the controller posts a project's pull-request links; no route means its default channel."""

    routes: list[NotifyRoute] = Field(default_factory=list, description="First matching route wins. Default: none, so every link goes to the controller's default channel.")


class Limits(_Strict):
    """Per rolling 24h, ad hoc only. A stolen operator SSH key cannot enumerate repos quickly."""

    grants_per_day: int = Field(default=20, ge=1, description="Ad hoc grants per rolling 24 hours. Default: 20.")
    mints_per_day: int = Field(default=60, ge=1, description="Ad hoc token mints per rolling 24 hours. Default: 60.")


class Level(StrEnum):
    """The read levels a repo can be at: always readable (standing) or by a time-limited grant (read)."""

    STANDING = "standing"
    READ = "read"


class Tier(StrEnum):
    """Which confinement profile a repo is served under. The only spelling of these words (T9)."""

    STANDARD = "standard"
    CRITICAL = "critical"
    POLICY = "policy"
    GATE = "gate"


class Code(StrEnum):
    """Why a decision came out as it did. Callers branch on this, never on `Decision.reason` (display text only)."""

    ALLOWED = "allowed"
    DENIED = "denied"  # a deny pattern matched
    NOT_LISTED = "not_listed"  # no allow entry matches
    CRITICAL_NEEDS_ENTRY = "critical_needs_entry"  # critical repo: an explicit entry, not a wildcard
    ALREADY_READABLE = "already_readable"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    code: Code
    ttl_default: int | None = None
    ttl_max: int | None = None


def _hits(patterns: list[str], repo: str) -> list[str]:
    return [p for p in patterns if fnmatch.fnmatchcase(repo, p.lower())]


class Installed:
    """The repos the reader App is installed on, as of the last standing refresh (lower-case owner/name)."""

    def __init__(self) -> None:
        self.repos: set[str] = set()
        self.selection: dict[str, str] = {}  # installation login -> "all" | "selected"

    def __call__(self, repo: str) -> bool:
        return repo.lower() in self.repos


class AppRef(_Strict):
    """One GitHub App, as the policy names it: public identifiers only (the key stays in the deployment)."""

    client_id: str = Field(default="", description="The App's public client id. Default: empty (the App is off).")
    slug: str = Field(default="", description="The App's URL name; onboarding finds its installation by it. Default: empty.")


class Apps(_Strict):
    """The two GitHub Apps the broker acts as."""

    reader: AppRef = Field(default_factory=AppRef, description="The read-only App behind standing and ad hoc reads.")
    pusher: AppRef = Field(default_factory=AppRef, description="The App that mints one-repo push tokens and serves the git gate.")


class Policy(_Strict):
    github_apps: Apps = Field(default_factory=Apps)  # GitHub App identities (was `apps:`, which collides with apps/<app>.yaml)
    read: Read = Field(default_factory=Read)
    write: Write = Field(default_factory=Write)
    limits: Limits = Field(default_factory=Limits)
    notify: Notify = Field(default_factory=Notify)
    critical: list[str] = Field(default_factory=list)  # never implied: only a glob-free allow entry reaches these
    _installed: Callable[[str], bool] | None = PrivateAttr(default=None)

    @model_validator(mode="before")
    @classmethod
    def _legacy_keys(cls, data: object) -> object:
        """The unversioned file's migrations (ta-policy-tree 6.1): removed write keys are refused, `apps:` becomes `github_apps:`."""
        if not isinstance(data, dict):
            return data
        gone = [f"write.{k}" for k in REMOVED_WRITE_KEYS if isinstance(data.get("write"), dict) and k in data["write"]]
        if gone:
            raise ValueError(f"{', '.join(gone)} removed (D22: the approved write tier is gone; writes are the push tier "
                             "or the operator's own push): delete them from the policy")
        if "apps" in data:  # ponytail: one-release alias for the old key; the tree's `policy migrate` replaces it
            if "github_apps" in data:
                raise ValueError("both `apps:` and `github_apps:` are set: delete `apps:`")
            warnings.warn("policy key `apps:` is renamed `github_apps:`; rename it (accepted for one release)", stacklevel=2)
            data = {("github_apps" if k == "apps" else k): v for k, v in data.items()}
        return data

    # --- the surface both policy kinds share (PolicyView), so callers do not care which one the deployment runs ---
    @property
    def profile(self) -> Profile:
        return self.write.push.profile

    @property
    def per_day(self) -> int:
        return self.write.push.per_day

    @property
    def max_concurrent(self) -> int:
        return self.write.push.max_concurrent

    def per_repo_per_day(self, repo: str) -> int:
        return self.write.push.per_repo_per_day

    def ci_read(self, repo: str) -> bool:
        return self.write.push.ci_read

    def ci_read_any(self) -> bool:
        """Does any push token need the checks, runs and statuses permissions? (What the Pusher App must be granted.)"""
        return self.write.push.ci_read

    def static_workflows(self, repo: str) -> list[str]:
        return self.write.push.static_workflows.get(repo.lower(), [])

    def gate(self, repo: str) -> Gate:
        """The gate policy for `repo`: the namespace profile and nothing else (the single-file policy has no per-repo gate keys)."""
        from terracotta_general.gate.validator import Gate

        return Gate.namespace(self.write.push.profile.namespace)

    def version(self) -> str | None:
        return None  # a file has no release

    def bind(self, installed: Callable[[str], bool]) -> Policy:
        """A copy that can see which repos the Apps are installed on (what `implied` is checked against)."""
        p = self.model_copy()
        p._installed = installed
        return p

    def is_critical(self, repo: str) -> bool:
        return bool(_hits(self.critical, repo.lower()))

    def _allow_hits(self, patterns: list[str], repo: str) -> list[str]:
        hits = _hits(patterns, repo)
        if _hits(self.critical, repo):  # a critical repo needs its own name in the list, not a wildcard
            hits = [h for h in hits if not any(c in h for c in "*?[")]
        return hits

    @classmethod
    def load(cls, text: str) -> Policy:
        try:
            data = yaml.load(text, _UniqueKeys) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"not valid YAML: {str(e).splitlines()[0]}") from None
        pol = cls.model_validate(data)
        if (missing := [r for r in pol.write.push.critical if r not in {c.lower() for c in pol.critical}]):
            raise ValueError(f"write.push.critical lists {missing[0]}, which is not in the top-level `critical:` list: "
                             "a critical repo must also be in the critical set (the read side and the daily sweep)")
        if not NAMESPACE.fullmatch(pol.write.push.profile.namespace):
            raise ValueError("write.push.profile.namespace must be a directory prefix such as ta/** (below the floor)")
        parse_ttl(pol.read.adhoc.max_ttl)
        crit = {c.lower() for c in pol.critical}
        for r in pol.write.push.gate:
            if r in crit:
                raise _gate_err("gate-critical", f"write.push.gate lists {r}, a critical repo: the gate is the only barrier, never for critical repos")
            if _hits(pol.write.deny + pol.write.push.deny, r):
                raise _gate_err("gate-denied", f"write.push.gate lists {r}, which a write deny pattern matches")
        for pat in pol.write.push.ci_merge:
            if (hit := [c for c in crit if fnmatch.fnmatchcase(c, pat.lower())]):
                raise ValueError(f"write.push.ci_merge {pat!r} matches the critical repo {hit[0]}: CI never merges a critical repo [ci-merge-critical]")
        return pol

    def ci_merge(self, repo: str) -> bool:
        """Does a CI workflow merge this repo's agent PRs (so the broker posts no 'ready for review' notice)?"""
        return bool(_hits(self.write.push.ci_merge, repo.lower()))

    def decide(self, repo: str, level: Level) -> Decision:
        """Is `repo` (owner/name) permitted at `level`? `reason` is a plain-words trace."""
        repo = repo.lower()
        implied = False
        level = Level(level)  # a plain string from a stored grant or a request is checked here, once
        if level is Level.STANDING:
            allow, deny = self.read.standing.allow, self.read.standing.deny
            implied = self.read.implied
        elif level is Level.READ:
            if self.decide(repo, Level.STANDING).allowed:
                return Decision(False, "already readable: it is on the standing allowlist", Code.ALREADY_READABLE)
            allow, deny = self.read.adhoc.allow, self.read.standing.deny
        else:
            raise ValueError(f"unknown level {level!r}")
        d = _hits(deny, repo)
        if d:
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        a = self._allow_hits(allow, repo)
        critical = bool(_hits(self.critical, repo))
        if not a and implied and not critical and self._installed is not None and self._installed(repo):
            a = ["implied"]
        if not a:
            return Decision(False, f"no {level} allow pattern matches"
                            + (" (critical repo: needs an explicit entry, not a wildcard)" if critical else ""),
                            Code.CRITICAL_NEEDS_ENTRY if critical else Code.NOT_LISTED)
        why = "implied by the reader App installation" if a == ["implied"] else f"allowed by {a[0]!r}"
        if level is Level.READ:
            cap = parse_ttl(self.read.adhoc.max_ttl)
            return Decision(True, why, Code.ALLOWED, cap, cap)
        return Decision(True, why, Code.ALLOWED)

    def push_eligible(self, repo: str) -> Decision:
        """May the unattended push tier serve `repo`? (Whether it is confined is checked at GitHub, per mint.)"""
        repo = repo.lower()
        p = self.write.push
        if d := _hits(p.deny + self.write.deny + self.read.standing.deny, repo):
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        if p.policy is not None and repo == p.policy.repo:
            return Decision(True, "the policy remote, path-restricted (write.push.policy)", Code.ALLOWED)
        if repo in p.critical:
            return Decision(True, "listed in write.push.critical", Code.ALLOWED)
        if _hits(self.critical, repo):
            return Decision(False, "critical repo: needs its own write.push.critical entry", Code.CRITICAL_NEEDS_ENTRY)
        if not (a := _hits(p.allow, repo)):
            return Decision(False, "no write.push.allow pattern matches", Code.NOT_LISTED)
        return Decision(True, f"allowed by {a[0]!r}", Code.ALLOWED)

    def gate_eligible(self, repo: str) -> Decision:
        """Is `repo` served by the git gate? (Whether it is private is checked at GitHub, per request.) Never a token tier."""
        repo = repo.lower()
        if d := _hits(self.write.push.deny + self.write.deny + self.read.standing.deny, repo):
            return Decision(False, f"denied by pattern {d[0]!r}", Code.DENIED)
        if repo in self.write.push.gate:
            return Decision(True, "listed in write.push.gate", Code.ALLOWED)
        return Decision(False, "not in write.push.gate", Code.NOT_LISTED)

    def push_kind(self, repo: str) -> Tier:
        """STANDARD, CRITICAL or POLICY: which confinement profile `repo` must meet to get a push token."""
        repo, p = repo.lower(), self.write.push
        return Tier.POLICY if p.policy is not None and repo == p.policy.repo else Tier.CRITICAL if repo in p.critical else Tier.STANDARD

    def notify_channel(self, repo: str) -> str:
        """The chat channel for this repo's pull-request links, or "" for the controller's default."""
        return next((r.channel for r in self.notify.routes if _hits(r.repos, repo.lower())), "")

    def ci_accepted(self, repo: str) -> bool:
        p = self.write.push
        return p.profile.ci == "accepted" or bool(_hits(p.accept_ci, repo.lower()))

    def adhoc_permitted(self, repo: str) -> bool:
        """Is an existing ad hoc read grant still allowed? (`decide` refuses repos now on the standing list.)"""
        repo = repo.lower()
        return bool(self._allow_hits(self.read.adhoc.allow, repo)) and not _hits(self.read.standing.deny, repo)

    def clamp_ttl(self, level: Level, requested: str | None, repo: str) -> int:
        """TTL in seconds: the default if none requested, else capped by policy."""
        d = self.decide(repo, level)
        if not d.allowed:
            raise PermissionError(d.reason)
        assert d.ttl_default is not None and d.ttl_max is not None  # set for every allowed read
        if not requested:
            return d.ttl_default
        return min(parse_ttl(requested), d.ttl_max)


class PolicyView(Protocol):
    """What the broker and the gate ask of a policy. `Policy` (one file) and `PolicySet` (a tree) both answer it, so a deployment runs either."""

    @property
    def github_apps(self) -> Apps: ...
    @property
    def read(self) -> Read: ...
    @property
    def limits(self) -> Limits: ...

    @property
    def profile(self) -> Profile: ...
    @property
    def per_day(self) -> int: ...
    @property
    def max_concurrent(self) -> int: ...
    def per_repo_per_day(self, repo: str) -> int: ...
    def ci_read(self, repo: str) -> bool: ...
    def ci_read_any(self) -> bool: ...
    def static_workflows(self, repo: str) -> list[str]: ...
    def gate(self, repo: str) -> Gate: ...
    def version(self) -> str | None: ...
    def model_dump_json(self) -> str: ...
    def bind(self, installed: Callable[[str], bool]) -> PolicyView: ...
    def is_critical(self, repo: str) -> bool: ...
    def decide(self, repo: str, level: Level) -> Decision: ...
    def push_eligible(self, repo: str) -> Decision: ...
    def gate_eligible(self, repo: str) -> Decision: ...
    def push_kind(self, repo: str) -> Tier: ...
    def notify_channel(self, repo: str) -> str: ...
    def ci_accepted(self, repo: str) -> bool: ...
    def ci_merge(self, repo: str) -> bool: ...
    def adhoc_permitted(self, repo: str) -> bool: ...
    def clamp_ttl(self, level: Level, requested: str | None, repo: str) -> int: ...
