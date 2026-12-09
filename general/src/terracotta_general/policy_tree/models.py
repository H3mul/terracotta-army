"""Models of the policy tree (ta-policy-tree T2, T3, T10; gate grammar from ta-git-gate G16).

`Root` is `policy/broker.yaml`; `RepoFile` is one file under `policy/repos/<owner>/<repo>.yaml`. Every model and
field states its behaviour in `description`: that text is the schema's hover help and the generated reference.
"""

from __future__ import annotations

import typing
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from terracotta_general.policy import (
    NAMESPACE,
    Apps,
    Limits,
    Notify,
    Profile,
    Read,
    _exact_repo,
    _Strict,
    parse_ttl,
    policy_paths_floor,
)
from terracotta_general.policy_tree.types import PathScope, ProtectedRef, Ref, RuleError

RULES: dict[str, str] = {
    "ref-grammar": "a gate ref that is not a branch name or a `dir/**` prefix, or `$default` outside `protected`",
    "path-grammar": "a gate path that is not an exact file or a `dir/` prefix, or reaches `..`, `.git*` or a wildcard",
    "paths-empty": "`paths: []`: omit the key for the whole repo, or list at least one path",
    "policy-paths-floor": "a policy-remote path that reaches a path agents may never write",
    "namespace": "a push namespace that is not a `dir/**` prefix",
    "protected-needs-paths": "an exact `refs` entry that is also a literal `protected` branch, on a repo with no `paths` (a protected ref opens only with a path scope)",
    "gate-denied": "a gate repo matched by a deny pattern",
    "ci-merge-critical": "a `push.ci_merge` pattern that matches a critical repo",
    "policy-once": "more than one `policy` tier file: there is one policy remote",
    "schema-version": "a file whose `schema` is missing or not a version this engine reads",
    "ttl": "a duration that is not a number plus s, m or h",
}


SCHEMA_VERSIONS = (1,)  # versions this engine reads; a bump adds a migration here (ta-policy-tree 2.5)


def _check_schema(data: object) -> object:
    """`before` hook of every file model: a missing or unknown `schema` is refused with its own message, before field errors."""
    if isinstance(data, dict):
        v = data.get("schema")
        if v is None:
            raise RuleError("schema-version", f"`schema` is required (this engine reads {', '.join(map(str, SCHEMA_VERSIONS))})")
        if v not in SCHEMA_VERSIONS or isinstance(v, bool):
            raise RuleError("schema-version", f"`schema: {v}` is not supported (this engine reads {', '.join(map(str, SCHEMA_VERSIONS))}): upgrade the engine or run `policy migrate`")
    return data


class GatePolicy(_Strict):
    """What the git gate allows on one repo (`ta-git-gate` G15, G16). A repo file overrides the root `defaults` key by key."""

    refs: list[Ref] | None = Field(default=None, description=(
        "Branches the gate lets agents create and update: exact names (`main`) or `dir/**` prefixes (`ta/**`). Never a tag, "
        "a bare `*` or a mid-name wildcard [ref-grammar]. A protected branch opens only through an exact entry here. "
        "Default: inherit the root default."))
    paths: list[PathScope] | None = Field(default=None, description=(
        "Where a push may change files: exact files or `dir/` prefixes, checked on every commit the push adds, renames and mode changes counted. "
        "Applies to every ref in `refs`. Omitted: inherit the root default (itself omitted means the whole repo). Required when `refs` opens a protected branch. "
        "An empty list is refused [paths-empty]."))
    protected: list[ProtectedRef] | None = Field(default=None, description=(
        "Branches that `refs` globs never open: `$default` (the live default branch) and patterns such as `release/**`. Tags are always protected by the gate itself. "
        "A protected branch is fast-forward only and cannot be deleted, whatever `force` and `delete` say. Default: inherit the root default."))
    force: bool | None = Field(default=None, description="Whether a non-protected ref may be force-pushed. Default: inherit the root default.")
    delete: bool | None = Field(default=None, description="Whether a non-protected ref may be deleted. Default: inherit the root default.")

    @field_validator("paths")
    @classmethod
    def _not_empty(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and not v:
            raise RuleError("paths-empty", "paths is an empty list: omit it or list a path")
        return v


class GateDefaults(GatePolicy):
    """The gate's explicit defaults: nothing is implied, so `refs`, `protected`, `force` and `delete` are all required."""

    refs: list[Ref] = Field(description="Branches agents may write on every gate repo unless its file says otherwise. Required (for example `[ta/**]`).")
    protected: list[ProtectedRef] = Field(description="Protected branches on every gate repo unless its file says otherwise. Required (for example `[$default, release/**]`).")
    force: bool = Field(description="Whether non-protected refs may be force-pushed. Required.")
    delete: bool = Field(description="Whether non-protected refs may be deleted. Required.")


class GateRoot(_Strict):
    """The gate's root policy."""

    defaults: GateDefaults = Field(description="The explicit gate policy every gate repo starts from. Required: a policy without it is refused.")


class PushDefaults(_Strict):
    """Push-tier knobs at root. A repo file of the `standard` or `critical` tier overrides the per-repo ones."""

    deny: list[str] = Field(default_factory=list, description="Repo patterns refused for every push tier (and the gate). Default: none.")
    ci_merge: list[str] = Field(default_factory=list, description="Repo patterns whose spec PRs a CI workflow merges, which only switches off the chat notice. Never matches a critical repo [ci-merge-critical]. Default: none.")
    profile: Profile = Field(default_factory=Profile, description="The confinement profile a repo must show before it gets a push token. Root only.")
    per_repo_per_day: int = Field(default=24, ge=1, description="Push tokens per repo per day; a repo file may override it. Default: 24.")
    per_day: int = Field(default=100, ge=1, description="Push tokens per day across all repos. Root only. Default: 100.")
    max_concurrent: int = Field(default=4, ge=1, description="Push tokens live at once. Root only. Default: 4.")
    ci_read: bool = Field(default=False, description="Whether push tokens also read checks, Actions runs and statuses (the Pusher App must have those permissions); a repo file may override it. Default: false.")


class _Versioned(_Strict):
    @model_validator(mode="before")
    @classmethod
    def _schema(cls, data: object) -> object:
        return _check_schema(data)


class Root(_Versioned):
    """`policy/broker.yaml`: everything that is not per repo, plus the defaults a repo file overrides."""

    schema_version: Literal[1] = Field(alias="schema", description="Schema version of this file. Required; an unknown version is refused.")
    github_apps: Apps = Field(default_factory=Apps, description="The GitHub Apps' public identifiers (keys stay in the deployment).")
    read: Read = Field(default_factory=Read, description="Read access for repos that have no file, and the standing deny list.")
    deny: list[str] = Field(default_factory=list, description="Repo patterns the broker refuses for every write route. Default: none.")
    push: PushDefaults = Field(default_factory=PushDefaults, description="Push-tier defaults and deny patterns.")
    gate: GateRoot = Field(description="Git gate root policy. Required.")
    limits: Limits = Field(default_factory=Limits, description="Ad hoc grant and mint limits.")
    notify: Notify = Field(default_factory=Notify, description="Where pull-request links are posted.")

    @model_validator(mode="after")
    def _checks(self) -> Root:
        if not NAMESPACE.fullmatch(self.push.profile.namespace):
            raise RuleError("namespace", "push.profile.namespace must be a directory prefix such as ta/**")
        try:
            parse_ttl(self.read.adhoc.max_ttl)
        except ValueError as e:
            raise RuleError("ttl", str(e)) from None
        return self


class _RepoBase(_Versioned):
    schema_version: Literal[1] = Field(alias="schema", description="Schema version of this file. Required; an unknown version is refused.")
    repo: str | None = Field(default=None, description="Optional echo of the repo name. When present it must equal the file path, lowercase. Default: omitted (the path is the identity).")
    project: str | None = Field(default=None, description="The project this repo belongs to; a project's repo list is derived from these. Default: none.")
    labels: list[str] = Field(default_factory=list, description="Free tags that sweeps and nag vectors select on. Default: none.")
    standing: bool | None = Field(default=None, description="Whether this repo is readable at all times. true: it is, unless a deny pattern matches; false: it is not, even where a root wildcard allows it (ad hoc reads stay the root's call). Either replaces the root standing rules and `implied` for this repo. Default: inherit the root `read` rules.")

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str | None) -> str | None:
        if v is not None and v != v.lower():
            raise ValueError(f"repo takes the lowercase name {v.lower()!r}: the path is lowercase and is the identity")
        return None if v is None else _exact_repo(v, "repo")


class _TokenKnobs(_RepoBase):
    ci_read: bool | None = Field(default=None, description="Whether push tokens for this repo also read checks and runs. Default: inherit the root value.")
    per_repo_per_day: int | None = Field(default=None, ge=1, description="Push tokens per day for this repo. Default: inherit the root value.")


class GateRepo(_RepoBase, GatePolicy):
    """A repo served by the git gate: no ruleset is needed, the gate enforces the policy."""

    tier: Literal["gate"] = Field(description="The tier. `gate`: the git gate is the barrier and no token is minted. Required.")


class StandardRepo(_TokenKnobs):
    """A repo on the ruleset-and-token path."""

    tier: Literal["standard"] = Field(description="The tier. `standard`: rulesets confine the Pusher token to the push namespace. Required.")
    accept_ci: bool = Field(default=False, description="When true, workflows reachable from the namespace may run with secrets: the operator's decision for this repo. Default: false.")


class Hardening(_Strict):
    """What the daily sweep checks on a critical repo against the baseline in `docs/hardening.md` (the keys of `hardening/critical.toml`).
    Every key is optional; an omitted key means the sweep's strict default."""

    visibility: Literal["public", "private"] | None = Field(default=None, description="Fail the sweep if the repo is not this. Default: not checked.")
    checks: list[str] | None = Field(default=None, description="Status checks that must be required on the default branch. Default: at least one. An empty list means none are set up yet.")
    min_approvals: int | None = Field(default=None, ge=0, description="Required approving reviews; 0 is fine for a solo owner. Default: the sweep's baseline.")
    actions: Literal["selected", "any"] | None = Field(default=None, description="`selected`: only the listed actions may run; `any`: accepted, with a warning. Default: selected.")
    allowed_actions: list[str] | None = Field(default=None, description="Third-party actions a `selected` repo may run, as `owner/repo@*` patterns; the repo's allowlist must equal this list. Default: none.")
    pin_actions: bool | None = Field(default=None, description="true: GitHub must enforce SHA pinning and an unpinned third-party action fails; otherwise it warns. Default: false.")
    interaction: str | None = Field(default=None, description="Public repos: who may open pull requests, issues and comments (`collaborators_only`). Default: not checked.")
    collaborators: list[str] | None = Field(default=None, description="Extra logins with direct access (the administrator always may). Default: none.")
    owners: list[str] | None = Field(default=None, description="Extra CODEOWNERS owners (the administrator owns everything). Default: none.")
    admin: str | None = Field(default=None, description="This repo's administrator. Default: the repo owner.")
    environments: list[str] | None = Field(default=None, description="Environments that must exist with the administrator as a required reviewer. Default: none.")
    admin_bypass: bool | None = Field(default=None, description="false: a ruleset with no bypass actor is intended. Default: true (the sweep warns and prints the command that adds the admin role in pull-request mode).")
    protect_tags: bool | None = Field(default=None, description="true: a tag ruleset must exist (release tags). Default: false.")


class CriticalRepo(_TokenKnobs):
    """A repo whose compromise would let an agent widen its own reach."""

    tier: Literal["critical"] = Field(description="The tier. `critical`: never implied by a wildcard, static-only CI, admin bypass in pull-request mode only. Required.")
    static_workflows: list[str] = Field(default_factory=list, description="Workflow files that are static (lint, schema, dry run) and so allowed on the namespace. Default: none.")
    hardening: Hardening = Field(default_factory=Hardening, description="What the daily sweep checks on this repo. Default: the sweep's strict baseline.")


class PolicyRepo(_RepoBase):
    """The policy remote itself, path-restricted."""

    tier: Literal["policy"] = Field(description="The tier. `policy`: agent PRs may touch only `paths`, and the repo must require the agent-paths check. Required.")
    paths: list[str] = Field(default_factory=lambda: ["workflows/**", "apps/**", "capabilities/**"],
                             description="Paths an agent PR may touch. One that reaches a never-writable path is refused [policy-paths-floor]. Default: workflows, apps and capabilities.")

    @field_validator("paths")
    @classmethod
    def _floor(cls, v: list[str]) -> list[str]:
        try:
            return policy_paths_floor(v, "paths")
        except ValueError as e:
            raise RuleError("policy-paths-floor", str(e)) from None


RepoFile = Annotated[GateRepo | StandardRepo | CriticalRepo | PolicyRepo, Field(discriminator="tier")]

_REPO_VARIANTS: tuple[type[BaseModel], ...] = (GateRepo, StandardRepo, CriticalRepo, PolicyRepo)


def _models_in(annotation: object) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    out: list[type[BaseModel]] = []
    for a in typing.get_args(annotation):
        out += _models_in(a)
    return out


def path(model: type[BaseModel], dotted: str) -> str:
    """A dotted key path, checked against the models. Code that must name a key in a message calls this, so a renamed or
    removed key fails at the call (import time for a module constant) and the key-literal lint (T9) has one place to allow."""
    m: type[BaseModel] | None = model
    for seg in dotted.split("."):
        field = None if m is None else next((f for n, f in m.model_fields.items() if (f.alias or n) == seg), None)
        if field is None:
            raise KeyError(f"{dotted!r} is not a key of {model.__name__} (at {seg!r})")
        subs = _models_in(field.annotation)
        m = subs[0] if subs else None
    return dotted


def key_paths(model: type[BaseModel], prefix: str = "") -> list[str]:
    """Every dotted key path a file of this model may carry, derived from the fields (never hand-listed)."""
    out: list[str] = []
    for name, f in model.model_fields.items():
        path = prefix + (f.alias or name)
        out.append(path)
        for sub in _models_in(f.annotation):
            out += key_paths(sub, path + ".")
    return out


def vocabulary() -> dict[str, list[str]]:
    """The keys and rule ids the policy tree supports, for the coverage lint and the docs lint."""
    keys = key_paths(Root, "root.")
    for v in _REPO_VARIANTS:
        tier = v.model_fields["tier"].annotation
        keys += key_paths(v, f"repo[{typing.get_args(tier)[0]}].")
    return {"key": sorted(set(keys)), "rule": sorted(RULES)}
