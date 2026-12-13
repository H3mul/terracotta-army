"""Models of the policy documents (ta-policy-tree T1 to T3, T10, T11; gate grammar from ta-git-gate G16).

Every document has `schema`, `kind` and a `metadata` block. `GitBroker` (any file under `policy/brokers/`) is the git family's root: its `grants` and
`notify` blocks are the defaults every member inherits. `GitRepo` (any file under `policy/repos/`) makes a repo a member and
overrides those blocks key by key. Every model and field states its behaviour in `description`: that text is the schema's hover help
and the generated reference.
"""

from __future__ import annotations

import re
import typing
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from terracotta_general.audit import looks_like_credential
from terracotta_general.policy import _Strict, parse_remote_repo, parse_ttl
from terracotta_general.policy_tree.types import PathScope, Ref, RuleError

RULES: dict[str, str] = {
    "ref-grammar": "a gate ref that is not a branch name, a `dir/**` prefix or `$default`",
    "path-grammar": "a gate path that is not an exact file or a `dir/` prefix, or reaches `..`, `.git*` or a wildcard",
    "paths-empty": "`paths: []`: omit the key for the whole repo, or list at least one path",
    "default-needs-paths": "an `allowed_refs` entry that opens the default branch on a repo with no `paths` (the default branch opens only with a path scope)",
    "schema-version": "a document whose `schema` is missing or not a version this engine reads",
    "ttl": "a duration that is not a number plus s, m or h",
    "root-only": "a key that only the GitBroker document may set, in a GitRepo document",
    "name-grammar": "a `metadata.name` that is not lowercase letters, digits, `.`, `_` or `-`",
    "name-once": "two documents of one kind with the same `metadata.name`",
    "repo-remote": "a `repo` that is not a lowercase host-qualified remote the broker serves (`github.com/owner/name`)",
    "repo-once": "two GitRepo documents naming the same remote",
    "kind-directory": "a document whose kind does not match the directory it is in",
    "broker-once": "two documents of one broker kind (`GitBroker`): a family has one broker document",
    "list-unique": "a label or notification event listed twice",
    "label-grammar": "a label that is not lowercase letters, digits, `.`, `_` or `-`",
    "annotation-limits": "an annotation key, value or total over the size caps, or a key that is not lowercase with an optional namespace",
    "annotation-secret": "an annotation value that looks like a credential (the policy repo is public)",
    "tool-name": "a `tool` that is not a plain package or `owner/repo` name for its backend",
    "tool-version": "a tool `version` that is not one exact version (a range, `latest` or a moving tag)",
    "tool-checksum": "a `sha256` that is not a map of platform to 64 lowercase hex digits, missing for the `github` backend, or given for another backend",
    "tool-once": "two WorkspaceTool documents pinning the same backend and tool",
}

SCHEMA_VERSIONS = (1,)  # versions this engine reads; a bump adds a migration here (ta-policy-tree 2.5)
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
ANNOTATION_KEY = re.compile(r"(?:[a-z0-9][a-z0-9.-]*/)?[a-z0-9][a-z0-9._-]*")
KEY_MAX, VALUE_MAX, TOTAL_MAX = 63, 1024, 8192  # characters per key, per value, per document


def _check_schema(data: object) -> object:
    """`before` hook of every document: a missing or unknown `schema` is refused with its own message, before field errors."""
    if isinstance(data, dict):
        v = data.get("schema")
        if v is None:
            raise RuleError("schema-version", f"`schema` is required (this engine reads {', '.join(map(str, SCHEMA_VERSIONS))})")
        if v not in SCHEMA_VERSIONS or isinstance(v, bool):
            raise RuleError("schema-version", f"`schema: {v}` is not supported (this engine reads {', '.join(map(str, SCHEMA_VERSIONS))}): upgrade the engine")
    return data


def _unique(v: list[Any], what: str) -> list[Any]:
    if len(set(v)) != len(v):
        raise RuleError("list-unique", f"{what} lists a value twice")
    return v


class Metadata(_Strict):
    """The header block every document carries."""

    name: str = Field(description=(
        "The unique identifier other documents reference this one by: lowercase letters, digits, `.`, `_` and `-`, at most 63 characters, "
        "unique among documents of the same kind. Required."))
    labels: list[str] = Field(default_factory=list, description=(
        "Free tags, and the only thing a selector reads (lowercase letters, digits, `.`, `_`, `-`). The broker and gate give them no meaning. Default: none."))
    annotations: dict[str, str] = Field(default_factory=dict, description=(
        "Ad hoc notes for tools and people (a tool's record, an owner, a link): never selected on and never decisive, so no enforcement code reads them. "
        "Keys are lowercase with an optional namespace (`onboard.ta/verified-at`), at most 63 characters; values at most 1 KiB; 8 KiB per document; "
        "a value that looks like a credential is refused because the policy repo is public. Default: none."))

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME.fullmatch(v):
            raise RuleError("name-grammar", f"{v!r} is not a name: lowercase letters, digits, `.`, `_`, `-`, at most 63 characters, not starting with a symbol")
        return v

    @field_validator("labels")
    @classmethod
    def _labels(cls, v: list[str]) -> list[str]:
        for x in v:
            if not NAME.fullmatch(x):
                raise RuleError("label-grammar", f"{x!r} is not a label: lowercase letters, digits, `.`, `_`, `-`, at most 63 characters")
        return _unique(v, "labels")

    @field_validator("annotations")
    @classmethod
    def _annotations(cls, v: dict[str, str]) -> dict[str, str]:
        total = 0
        for k, x in v.items():
            if len(k) > KEY_MAX or not ANNOTATION_KEY.fullmatch(k):
                raise RuleError("annotation-limits", f"annotation key {k!r} is not lowercase with an optional namespace, or is over {KEY_MAX} characters")
            if len(x) > VALUE_MAX:
                raise RuleError("annotation-limits", f"annotation {k!r} is over {VALUE_MAX} characters")
            if looks_like_credential(x):
                raise RuleError("annotation-secret", f"annotation {k!r} looks like a credential: the policy repo is public")
            total += len(k) + len(x)
        if total > TOTAL_MAX:
            raise RuleError("annotation-limits", f"annotations total {total} characters, over {TOTAL_MAX}")
        return v


class Selector(_Strict):
    """Chooses repos by their metadata: the one way a kind other than `GitRepo` may name a set of repos."""

    labels: list[str] = Field(default_factory=list, description="Labels a repo must carry, all of them. Default: none, so any repo.")
    project: str | None = Field(default=None, description="The project a repo must belong to. Default: any project.")


class NotifyEvent(StrEnum):
    """The pull-request events a repo can notify on."""

    PR_OPEN = "pr_open"  # an agent opened a pull request: the "ready for review" notice
    PR_MERGED = "pr_merged"  # a pull request a CI merger handles has an outcome
    PR_STALLED = "pr_stalled"  # a watched pull request had no outcome by the end of the watch window


class Notify(_Strict):
    """Which pull-request notices a repo posts, and where."""

    channel: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$", description=(
        "The chat channel for this repo's notices. Default: none, which is the controller's default channel."))
    events: list[NotifyEvent] = Field(description=(
        "The events that post a notice: `pr_open` (a pull request is ready for review), `pr_merged` (the outcome of a pull request a CI merger handles), "
        "`pr_stalled` (a watched pull request had no outcome in the watch window). A list replaces the inherited one; `[]` is silence. Required at the root."))
    hold_minutes: int | None = Field(default=None, ge=0, le=1440, description=(
        "How long a `pr_open` notice is held so CI can have its say first (a pull request that is merged meanwhile posts nothing). "
        "Default: 10 for a repo that notifies `pr_merged` (a CI merger handles its pull requests), 30 for any other."))

    @field_validator("events")
    @classmethod
    def _events(cls, v: list[NotifyEvent]) -> list[NotifyEvent]:
        return _unique(v, "notify.events")


class NotifyOverride(_Strict):
    """A repo's notification settings: each key it sets overrides the GitBroker's."""

    channel: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$", description="Overrides the root channel for this repo. Default: inherit the root value.")
    events: list[NotifyEvent] | None = Field(default=None, description="Overrides the root event list for this repo (it replaces it; `[]` is silence). Default: inherit the root value.")
    hold_minutes: int | None = Field(default=None, ge=0, le=1440, description="Overrides how long a `pr_open` notice is held for CI. Default: inherit the root value, else 10 (a `pr_merged` repo) or 30.")

    @field_validator("events")
    @classmethod
    def _events(cls, v: list[NotifyEvent] | None) -> list[NotifyEvent] | None:
        return v if v is None else _unique(v, "notify.events")


def _ttl(v: str | None) -> str | None:
    if v is not None:
        try:
            parse_ttl(v)
        except ValueError as e:
            raise RuleError("ttl", str(e)) from None
    return v


def _paths(v: list[str] | None) -> list[str] | None:
    if v is not None and not v:
        raise RuleError("paths-empty", "paths is an empty list: omit it or list a path")
    return v


class ReadGrant(_Strict):
    """Whether the sandbox may read the repo, and how long the credential lives."""

    enabled: bool = Field(description=(
        "Whether the sandbox may read this member: when git asks, the broker mints a one-repo read token. A repo that is not a member is never served. Required at the root."))
    ttl: str = Field(description=(
        "How long the read credential the broker hands out lives, as a number plus s, m or h (`30m`). A request cannot ask for another; "
        "GitHub's own 1 hour limit on installation tokens caps anything longer. Required at the root."))

    _check = field_validator("ttl")(_ttl)


class PushLimits(_Strict):
    """Rate limits on pushes through the gate."""

    per_repo_per_day: int = Field(ge=1, description="Pushes the gate accepts for one repo in a rolling 24 hours. Required at the root.")
    per_day: int = Field(ge=1, description="Pushes the gate accepts across all repos in a rolling 24 hours. Root only. Required.")
    max_concurrent: int = Field(ge=1, description="Pushes the gate processes at once. Root only. Required.")


class PushGrant(_Strict):
    """Whether agents may push to the repo through the git gate, and where."""

    enabled: bool = Field(description="Whether the gate accepts pushes for this member. Required at the root.")
    ci_read: bool = Field(description="Whether the read tokens for this member also read checks, Actions runs and statuses (the Reader App must have those permissions). Required at the root.")
    allowed_refs: list[Ref] = Field(description=(
        "Branches the gate lets agents create and update: exact names (`main`), `dir/**` prefixes (`ta/**`), or `$default` (the live default branch). "
        "Never a tag, a bare `*` or a mid-name wildcard [ref-grammar]. The default branch opens only through an exact entry or `$default`, and only with `paths`. Required at the root."))
    denied_refs: list[Ref] = Field(description=(
        "Branches taken out of `allowed_refs`, same grammar; a ref is pushable when it matches `allowed_refs` and not `denied_refs`. "
        "The root default `[$default]` keeps agents off the default branch. Required at the root."))
    paths: list[PathScope] | None = Field(default=None, description=(
        "Where a push may change files: exact files or `dir/` prefixes, checked on every commit the push adds, renames and mode changes counted. "
        "Applies to every allowed ref. Default: absent, the whole repo. Required (non-empty) when `allowed_refs` opens the default branch [default-needs-paths]. An empty list is refused [paths-empty]."))
    allow_force: bool = Field(description="Whether a non-default ref may be force-pushed. The default branch is always fast-forward only. Required at the root.")
    allow_delete: bool = Field(description="Whether a non-default ref may be deleted. The default branch is never deleted. Required at the root.")
    limits: PushLimits = Field(description="Rate limits on pushes. Required at the root.")

    _paths = field_validator("paths")(_paths)


class Grants(_Strict):
    """What agents may do with a repo: read it, push to it."""

    read: ReadGrant = Field(description="Read access. Required at the root.")
    push: PushGrant = Field(description="Push access through the git gate. Required at the root.")


class ReadOverride(_Strict):
    """A repo's read settings: each key it sets overrides the root's."""

    enabled: bool | None = Field(default=None, description="Overrides whether the sandbox may read this repo. Default: inherit the root value.")
    ttl: str | None = Field(default=None, description="Overrides the read credential lifetime for this repo. Default: inherit the root value.")

    _check = field_validator("ttl")(_ttl)


class PushLimitsOverride(_Strict):
    """A repo's push limits: only the per-repo one may be overridden."""

    per_repo_per_day: int | None = Field(default=None, ge=1, description="Overrides the pushes per rolling 24 hours for this repo. Default: inherit the root value.")

    @model_validator(mode="before")
    @classmethod
    def _root_only(cls, data: object) -> object:
        if isinstance(data, dict) and (bad := [k for k in ("per_day", "max_concurrent") if k in data]):
            raise RuleError("root-only", f"`{bad[0]}` is set in the GitBroker document only")
        return data


class PushOverride(_Strict):
    """A repo's push settings: each key it sets overrides the root's."""

    enabled: bool | None = Field(default=None, description="Overrides whether the gate accepts pushes for this repo. Default: inherit the root value.")
    ci_read: bool | None = Field(default=None, description="Overrides whether read tokens for this repo also read checks and runs. Default: inherit the root value.")
    allowed_refs: list[Ref] | None = Field(default=None, description="Overrides (replaces) the allowed refs for this repo. Default: inherit the root value.")
    denied_refs: list[Ref] | None = Field(default=None, description="Overrides (replaces) the denied refs for this repo; `[]` clears the root's. Default: inherit the root value.")
    paths: list[PathScope] | None = Field(default=None, description="Overrides (replaces) the path scope for this repo. Default: inherit the root value, which may be the whole repo.")
    allow_force: bool | None = Field(default=None, description="Overrides whether non-default refs may be force-pushed on this repo. Default: inherit the root value.")
    allow_delete: bool | None = Field(default=None, description="Overrides whether non-default refs may be deleted on this repo. Default: inherit the root value.")
    limits: PushLimitsOverride | None = Field(default=None, description="Overrides this repo's push limits. Default: inherit the root values.")

    _paths = field_validator("paths")(_paths)


class GrantsOverride(_Strict):
    """A repo's grants: a block it omits, or a key it leaves out, is inherited from the GitBroker."""

    read: ReadOverride | None = Field(default=None, description="Overrides read settings for this repo, key by key. Default: inherit the root block.")
    push: PushOverride | None = Field(default=None, description="Overrides push settings for this repo, key by key. Default: inherit the root block.")


class Document(_Strict):
    """The header every document carries; the loader dispatches on `kind` before parsing the rest."""

    schema_version: Literal[1] = Field(alias="schema", description="Schema version of this document. Required; an unknown version is refused.")
    metadata: Metadata = Field(description="The document's name, labels and annotations. Required.")

    @model_validator(mode="before")
    @classmethod
    def _schema(cls, data: object) -> object:
        return _check_schema(data)


class GitBroker(Document):
    """A file under `policy/brokers/`: the git family's policy root: the defaults every member inherits. It names no repo. GitHub Apps are not policy: their client ids and keys come from the deployment (`TG_GITHUB_APP_READER_CLIENT_ID`, `TG_GITHUB_APP_PUSHER_CLIENT_ID`)."""

    kind: Literal["GitBroker"] = Field(description="The resource type. Required.")

    @model_validator(mode="before")
    @classmethod
    def _no_apps(cls, data: object) -> object:
        if isinstance(data, dict) and "github_apps" in data:
            raise ValueError("github_apps is no longer policy: remove it; the Apps' client ids come from the deployment "
                             "(TG_GITHUB_APP_READER_CLIENT_ID, TG_GITHUB_APP_PUSHER_CLIENT_ID)")
        return data

    grants: Grants = Field(description="The defaults every member's grants start from; a GitRepo document overrides them key by key. Required: nothing is implied.")
    notify: Notify = Field(description="The default notification settings every member starts from. Required.")


class GitRepo(Document):
    """A member repo. A repo with no document is denied everything; one with a bare document inherits the GitBroker's defaults."""

    kind: Literal["GitRepo"] = Field(description="The resource type. Required.")
    repo: str = Field(description="The actual remote, host-qualified and lowercase: `github.com/owner/name`. Only github.com is served today. One document may claim a remote. Required.")
    project: str | None = Field(default=None, description="The project this repo belongs to, by name; a project's repo list is derived from these. Default: none.")
    grants: GrantsOverride | None = Field(default=None, description="Overrides the GitBroker's grants for this repo, key by key. Default: inherit all of them.")
    notify: NotifyOverride | None = Field(default=None, description="Overrides the GitBroker's notification settings for this repo, key by key. Default: inherit them.")

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str) -> str:
        try:
            if v != v.lower() or not v.startswith("github.com/"):
                raise ValueError
            parse_remote_repo(v)
        except ValueError:
            raise RuleError("repo-remote", f"{v!r} is not a lowercase remote the broker serves: write github.com/owner/name") from None
        return v

    @property
    def key(self) -> str:
        """`owner/name`, how git and the broker's callers name the repo."""
        return self.repo.removeprefix("github.com/")


ToolBackend = Literal["aqua", "github", "npm", "pipx"]
_TOOL_NAME: dict[str, re.Pattern[str]] = {
    "aqua": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*"),
    "github": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*"),
    "npm": re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"),
    "pipx": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*"),
}
_VERSION = re.compile(r"[0-9][0-9A-Za-z._+-]{0,63}")  # starts with a digit and has no `x` or `*` component: no `latest`, `lts`, `^1`, `~1`, `>=1`, `*`, `v`-less tags
_PLATFORM = re.compile(r"(?:linux|macos|windows)-(?:x64|arm64)")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ToolPin(_Strict):
    """One tool at one exact version from one backend: what a `mise` install pins. Shared by WorkspaceTool and, later, by toolchain declarations."""

    backend: ToolBackend = Field(description=(
        "Where the tool comes from: `aqua` (the aqua registry, which verifies its downloads), `github` (a release asset, needs `sha256`), `npm` or `pipx` "
        "(a package). No other backend is accepted: asdf plugins run arbitrary shell. Required."))
    tool: str = Field(description=(
        "The tool's name at its backend: `owner/repo` for `aqua` and `github`, the package name for `npm` and `pipx`. Letters, digits, `.`, `_`, `-` "
        "(and one `@scope/` for npm) only. Required."))
    version: str = Field(description=(
        "One exact version, starting with a digit: no range, no `latest`, no tag that moves. Required."))
    sha256: dict[str, str] = Field(default_factory=dict, description=(
        "SHA-256 of the release asset per platform (`linux-x64`, `linux-arm64`, ...), lowercase hex; `mise` refuses a download that does not match. Required for `github` and refused for the other backends (aqua, npm and pipx verify through their own registries). Default: none."))

    @field_validator("version")
    @classmethod
    def _version(cls, v: str) -> str:
        if not _VERSION.fullmatch(v) or re.search(r"(?:^|\.)[xX*](?:$|\.)", v):
            raise RuleError("tool-version", f"{v!r} is not one exact version: start with a digit, no range, `latest` or moving tag")
        return v

    @field_validator("sha256")
    @classmethod
    def _sha(cls, v: dict[str, str]) -> dict[str, str]:
        for plat, digest in v.items():
            if not _PLATFORM.fullmatch(plat) or not _SHA256.fullmatch(digest):
                raise RuleError("tool-checksum", f"sha256 {plat!r}: platform like `linux-x64` and 64 lowercase hex digits")
        return v

    @model_validator(mode="after")
    def _pin(self) -> ToolPin:
        if not _TOOL_NAME[self.backend].fullmatch(self.tool):
            raise RuleError("tool-name", f"{self.tool!r} is not a name the {self.backend} backend takes (aqua and github: owner/repo; npm: package; pipx: package)")
        if self.backend == "github" and not self.sha256:
            raise RuleError("tool-checksum", "the github backend needs `sha256` per platform: a release asset has no other integrity check")
        if self.backend != "github" and self.sha256:
            raise RuleError("tool-checksum", f"`sha256` is only for the github backend: {self.backend} verifies through its own registry")
        return self

    @property
    def spec(self) -> str:
        """The mise tool spec, `backend:tool`."""
        return f"{self.backend}:{self.tool}"


class WorkspaceTool(Document):
    """A file under `policy/workspace-tools/`: one extra tool the workspace may install beyond the image's vetted list. An agent asks for it with a pull request, a human merges it, and `ws tool sync` installs it at the pinned version."""

    kind: Literal["WorkspaceTool"] = Field(description="The resource type. Required.")
    pin: ToolPin = Field(description="The tool, its backend and its exact version. Required.")

    @property
    def key(self) -> str:
        return self.pin.spec


Doc = Annotated[GitBroker | GitRepo | WorkspaceTool, Field(discriminator="kind")]


@dataclass(frozen=True)
class Kind:
    """One row of the kind table (T11): where a kind's documents live and who reads them."""

    name: str
    model: type[Document]
    place: str  # the directory under the policy root that holds the kind's documents: `brokers` for a broker kind, one per kind (T12), `repos` for its members
    consumers: str
    attachments: tuple[str, ...] = ()  # directories of non-YAML files the kind's documents reference by name


KINDS = {k.name: k for k in (
    Kind("GitBroker", GitBroker, "brokers", "broker, gate"),
    Kind("GitRepo", GitRepo, "repos", "broker, gate"),
    Kind("WorkspaceTool", WorkspaceTool, "workspace-tools", "broker (serves the list), workspace (`ws tool sync`)"),
)}


def overlay[T: BaseModel](base: T, over: BaseModel | None) -> T:
    """`base` with every key `over` sets laid over it, key by key; a list or scalar replaces, a block recurses (T2)."""
    if over is None:
        return base
    update: dict[str, Any] = {}
    for name in type(over).model_fields:
        v = getattr(over, name)
        if v is None:
            continue
        b = getattr(base, name)
        update[name] = overlay(b, v) if isinstance(b, BaseModel) else v
    return base.model_copy(update=update)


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
    """Every dotted key path a document of this model may carry, derived from the fields (never hand-listed)."""
    out: list[str] = []
    for name, f in model.model_fields.items():
        p = prefix + (f.alias or name)
        out.append(p)
        for sub in _models_in(f.annotation):
            out += key_paths(sub, p + ".")
    return out


def vocabulary() -> dict[str, list[str]]:
    """The keys and rule ids the policy tree supports, for the coverage lint and the docs lint."""
    keys = [k for kind in KINDS.values() for k in key_paths(kind.model, f"{kind.name.lower()}.")]
    return {"key": sorted(set(keys)), "rule": sorted(RULES)}
