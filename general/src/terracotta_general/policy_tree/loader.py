"""Load a policy tree from a directory (ta-policy-tree T1, T7, T11).

`<dir>/broker.yaml` holds the one `Broker` document; every `*.yaml` under `<dir>/repos/` holds one or more `Repo` documents
(`---` separated), file names free. Each document is checked on its own and all problems are reported together; the invariants
that span documents (`name-once`, `repo-once`, then the set's own) run only on a clean tree (2.3).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from terracotta_general.policy import _UniqueKeys
from terracotta_general.policy_tree.models import KINDS, Broker, Document, Repo, path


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
    broker: Broker
    repos: dict[str, Repo]  # keyed by `owner/name` (lowercase), from the document's `repo`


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


def _documents(path: Path, rel: str, kind: str) -> tuple[list[Document], list[Problem]]:
    """Every document in one file, parsed as the `kind` that belongs in it (T11: the directory decides)."""
    raw, problems = _read(path, rel)
    docs: list[Document] = []
    for i, data in enumerate(raw):
        prefix = f"[{i}]." if len(raw) > 1 else ""
        if not isinstance(data, dict):
            problems.append(Problem(rel, prefix.rstrip("."), "a document is a mapping with `schema`, `kind` and `metadata`"))
        elif data.get("kind") != kind:  # policy-key: the loader dispatches on `kind` before any model parses the document
            problems.append(Problem(rel, prefix + "kind", f"expected `{kind}` here, got {data.get('kind')!r}: a document's kind must match its directory [kind-directory]"))  # policy-key: same
        else:
            try:
                docs.append(KINDS[kind].model.model_validate(data))
            except ValidationError as e:
                problems += _problems(rel, prefix, e)
    if not raw and not problems:
        problems.append(Problem(rel, "", "the file holds no document"))
    return docs, problems


def load_tree(directory: str | Path) -> Tree:
    """Load and check every file. Raises `TreeError` listing every per-file problem found."""
    base = Path(directory)
    problems: list[Problem] = []
    known = {k.place for k in KINDS.values()} | {a for k in KINDS.values() for a in k.attachments}
    for p in sorted(base.iterdir()) if base.is_dir() else []:
        if p.name not in known or p.is_symlink():  # an entry nobody reads is a typo or a smuggled file, not something to ship in a release
            problems.append(Problem(p.name, "", "a symlink is not allowed in a policy tree" if p.is_symlink() else f"unknown entry: a policy tree holds only {', '.join(sorted(known))}"))

    brokers: list[Broker] = []
    rp = base / "broker.yaml"
    if rp.is_symlink():
        pass  # reported above
    elif not rp.is_file():
        problems.append(Problem("broker.yaml", "", "the Broker document file is missing"))
    else:
        docs, errs = _documents(rp, "broker.yaml", "Broker")
        problems += errs
        brokers = [d for d in docs if isinstance(d, Broker)]
        if not errs and len(brokers) != 1:
            problems.append(Problem("broker.yaml", "", f"holds {len(brokers)} Broker documents: there is exactly one [kind-directory]"))

    repos: dict[str, Repo] = {}
    names: dict[str, str] = {}
    rdir = base / "repos"
    for p in sorted(rdir.rglob("*") if rdir.is_dir() and not rdir.is_symlink() else []):
        if p.is_dir() and not p.is_symlink():
            continue  # its files are checked; an empty directory is harmless
        shown = f"repos/{p.relative_to(rdir)}"
        if p.is_symlink():
            problems.append(Problem(shown, "", "a symlink is not allowed in a policy tree"))
            continue
        if p.suffix != ".yaml":
            problems.append(Problem(shown, "", "only `.yaml` files are read (editor and backup files are not ignored: remove it)"))
            continue
        docs, errs = _documents(p, shown, "Repo")
        problems += errs
        for d in docs:
            assert isinstance(d, Repo)
            if (first := names.get(d.metadata.name)) is not None:
                problems.append(Problem(shown, path(Repo, "metadata.name"), f"{d.metadata.name!r} is already a Repo in {first} [name-once]"))
            elif d.key in repos:
                problems.append(Problem(shown, "repo", f"{d.repo!r} is already claimed by {repos[d.key].metadata.name!r} [repo-once]"))
            else:
                names[d.metadata.name], repos[d.key] = shown, d

    if problems or not brokers:
        raise TreeError(problems)
    return Tree(brokers[0], repos)
