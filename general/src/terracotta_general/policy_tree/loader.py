"""Load a policy tree from a directory (ta-policy-tree T1, T7, T11).

Every `*.yaml` under `<dir>/brokers/` holds broker documents (`GitBroker`: at most one per broker kind, `broker-once`) and every
`*.yaml` under `<dir>/repos/` holds one or more `GitRepo` documents (`---` separated); file names are free and the kind table says
which directory a kind lives in (T11, T12). Each document is checked on its own and all problems are reported together; the
invariants that span documents (`broker-once`, `name-once`, `repo-once`, then the set's own) run only on a clean tree (2.3).
A tree with no `GitBroker` loads: its family is off and `PolicySet` denies everything.
Every `*.yaml` under `<dir>/workspace-tools/` holds `WorkspaceTool` documents: standalone data, not a family (T13).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from terracotta_general.policy import _UniqueKeys
from terracotta_general.policy_tree.models import (
    KINDS,
    Document,
    GitBroker,
    GitRepo,
    WorkspaceTool,
    path,
)


@dataclass(frozen=True)
class Problem:
    file: str  # path relative to the tree
    key: str  # dotted key path inside the file, `[n]`-prefixed in a file of several documents; "" for the file itself
    msg: str

    def __str__(self) -> str:
        return f"{self.file}: {f'{self.key}: ' if self.key else ''}{self.msg}"


class TreeError(ValueError):
    def __init__(self, problems: list[Problem]):
        self.problems = problems
        super().__init__("\n".join(map(str, problems)))


@dataclass(frozen=True)
class Tree:
    broker: GitBroker | None  # None: no broker document, so the git family is off (T12)
    repos: dict[str, GitRepo]  # keyed by `owner/name` (lowercase), from the document's `repo`
    tools: dict[str, WorkspaceTool] = field(default_factory=dict)  # keyed by `backend:tool`, from the document's `pin`


def _read(path: Path, rel: str) -> tuple[list[object], list[Problem]]:
    try:
        return list(yaml.load_all(path.read_text(encoding="utf-8"), _UniqueKeys)), []
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        return [], [Problem(rel, "", f"not valid YAML{where}: {str(getattr(e, 'problem', None) or e).splitlines()[0]}")]
    except (ValueError, UnicodeDecodeError) as e:  # duplicate key, bad bytes
        return [], [Problem(rel, "", str(e))]


def _problems(rel: str, prefix: str, e: ValidationError) -> list[Problem]:
    out = []
    for err in e.errors():
        msg = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden":
            msg = "unknown key"
        elif err["type"] == "missing":
            msg = "required key is missing"
        out.append(Problem(rel, prefix + ".".join(map(str, err["loc"])), msg))
    return out


def _documents(path: Path, rel: str, kinds: tuple[str, ...]) -> tuple[list[Document], list[Problem]]:
    """Every document in one file, parsed as one of the `kinds` that belong in it (T11: the directory decides)."""
    raw, problems = _read(path, rel)
    docs: list[Document] = []
    for i, data in enumerate(raw):
        prefix = f"[{i}]." if len(raw) > 1 else ""
        if not isinstance(data, dict):
            problems.append(Problem(rel, prefix.rstrip("."), "a document is a mapping with `schema`, `kind` and `metadata`"))
        elif data.get("kind") not in kinds:  # policy-key: the loader dispatches on `kind` before any model parses the document
            problems.append(Problem(rel, prefix + "kind", f"expected {' or '.join(f'`{k}`' for k in kinds)} here, got {data.get('kind')!r}: a document's kind must match its directory [kind-directory]"))  # policy-key: same
        else:
            try:
                docs.append(KINDS[data["kind"]].model.model_validate(data))  # policy-key: same
            except ValidationError as e:
                problems += _problems(rel, prefix, e)
    if not raw and not problems:
        problems.append(Problem(rel, "", "the file holds no document"))
    return docs, problems


def _files(base: Path, place: str, problems: list[Problem]) -> Iterator[tuple[Path, str]]:
    """The `.yaml` files under `base/place`, any depth; a symlink or a non-YAML file is a problem, not ignored."""
    d = base / place
    for p in sorted(d.rglob("*") if d.is_dir() and not d.is_symlink() else []):
        if p.is_dir() and not p.is_symlink():
            continue  # its files are checked; an empty directory is harmless
        shown = f"{place}/{p.relative_to(d)}"
        if p.is_symlink():
            problems.append(Problem(shown, "", "a symlink is not allowed in a policy tree"))
        elif p.suffix != ".yaml":
            problems.append(Problem(shown, "", "only `.yaml` files are read (editor and backup files are not ignored: remove it)"))
        else:
            yield p, shown


def load_tree(directory: str | Path) -> Tree:
    """Load and check every file. Raises `TreeError` listing every per-file problem found."""
    base = Path(directory)
    if not base.is_dir():
        raise TreeError([Problem(str(base), "", "the policy directory does not exist")])
    problems: list[Problem] = []
    known = {k.place for k in KINDS.values()} | {a for k in KINDS.values() for a in k.attachments}
    for p in sorted(base.iterdir()):
        if p.name not in known or p.is_symlink():  # an entry nobody reads is a typo or a smuggled file, not something to ship in a release
            problems.append(Problem(p.name, "", "a symlink is not allowed in a policy tree" if p.is_symlink() else f"unknown entry: a policy tree holds only {', '.join(sorted(known))}"))

    broker_kinds = tuple(k.name for k in KINDS.values() if k.place == "brokers")
    brokers: dict[str, tuple[str, Document]] = {}  # kind -> (file, document): a family has one broker document
    for p, shown in _files(base, "brokers", problems):
        docs, errs = _documents(p, shown, broker_kinds)
        problems += errs
        for d in docs:
            kind = type(d).__name__  # a kind's class is named as the kind
            if kind in brokers:
                problems.append(Problem(shown, "kind", f"{kind} is already defined in {brokers[kind][0]}: a family has one broker document [broker-once]"))
            else:
                brokers[kind] = (shown, d)

    repos: dict[str, GitRepo] = {}
    names: dict[str, str] = {}
    for p, shown in _files(base, "repos", problems):
        docs, errs = _documents(p, shown, ("GitRepo",))
        problems += errs
        for d in docs:
            assert isinstance(d, GitRepo)
            if (first := names.get(d.metadata.name)) is not None:
                problems.append(Problem(shown, path(GitRepo, "metadata.name"), f"{d.metadata.name!r} is already a GitRepo in {first} [name-once]"))
            elif d.key in repos:
                problems.append(Problem(shown, "repo", f"{d.repo!r} is already claimed by {repos[d.key].metadata.name!r} [repo-once]"))
            else:
                names[d.metadata.name], repos[d.key] = shown, d

    tools: dict[str, WorkspaceTool] = {}
    tool_names: dict[str, str] = {}
    for p, shown in _files(base, "workspace-tools", problems):
        docs, errs = _documents(p, shown, ("WorkspaceTool",))
        problems += errs
        for d in docs:
            assert isinstance(d, WorkspaceTool)
            if (first := tool_names.get(d.metadata.name)) is not None:
                problems.append(Problem(shown, path(WorkspaceTool, "metadata.name"), f"{d.metadata.name!r} is already a WorkspaceTool in {first} [name-once]"))
            elif d.key in tools:
                problems.append(Problem(shown, path(WorkspaceTool, "pin.tool"), f"{d.key!r} is already pinned by {tools[d.key].metadata.name!r}: one version of a tool [tool-once]"))
            else:
                tool_names[d.metadata.name], tools[d.key] = shown, d

    if problems:
        raise TreeError(problems)
    git = brokers["GitBroker"][1] if "GitBroker" in brokers else None
    assert git is None or isinstance(git, GitBroker)
    return Tree(git, repos, tools)
