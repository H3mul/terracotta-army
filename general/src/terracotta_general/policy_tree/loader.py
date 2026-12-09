"""Load a policy tree from a directory (ta-policy-tree T1, T7).

`<dir>/broker.yaml` is the root; `<dir>/repos/<owner>/<repo>.yaml` is one repo, lowercase, nothing else under `repos/`.
Every file is checked on its own and all file problems are reported together; global invariants run only on a clean tree (2.3).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import TypeAdapter, ValidationError

from terracotta_general.policy import _UniqueKeys
from terracotta_general.policy_tree.models import RepoFile, Root

OWNER = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
STEM = re.compile(r"[a-z0-9._-]+")  # GitHub repo-name characters; a leading dot is allowed (`.github`)
_REPO = TypeAdapter(RepoFile)
KNOWN = {"broker.yaml", "repos"}  # grows when another kind (projects, workflows, ...) gets a model


@dataclass(frozen=True)
class Problem:
    file: str  # path relative to the tree
    key: str  # dotted key path inside the file, "" for the file itself
    msg: str

    def __str__(self) -> str:
        return f"{self.file}: {f'{self.key}: ' if self.key else ''}{self.msg}"


class TreeError(ValueError):
    def __init__(self, problems: list[Problem]):
        self.problems = problems
        super().__init__("\n".join(map(str, problems)))


@dataclass(frozen=True)
class Tree:
    root: Root
    repos: dict[str, RepoFile]  # keyed by lowercase `owner/repo`, from the path


def _read(path: Path, rel: str) -> tuple[object, list[Problem]]:
    try:
        return yaml.load(path.read_text(encoding="utf-8"), _UniqueKeys) or {}, []
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        return None, [Problem(rel, "", f"not valid YAML{where}: {str(getattr(e, 'problem', None) or e).splitlines()[0]}")]
    except (ValueError, UnicodeDecodeError) as e:  # duplicate key, bad bytes
        return None, [Problem(rel, "", str(e))]


def _problems(rel: str, e: ValidationError, tier_tag: bool) -> list[Problem]:
    out = []
    for err in e.errors():
        loc = list(err["loc"])
        if tier_tag and loc and loc[0] in ("gate", "standard", "critical", "policy"):
            loc = loc[1:]  # the discriminated-union tag is not a key
        msg = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden":
            msg = "unknown key"
        elif err["type"] == "missing":
            msg = "required key is missing"
        out.append(Problem(rel, ".".join(map(str, loc)), msg))
    return out


def _check_path(rel: Path, p: Path) -> str | None:
    """T1: the path is the identity. None if `rel` (relative to repos/) is a valid repo file path, else why not."""
    if p.is_symlink():
        return "a symlink is not allowed in a policy tree"
    if len(rel.parts) != 2:
        return "a repo file lives at repos/<owner>/<repo>.yaml, no deeper or shallower"
    owner, name = rel.parts
    if str(rel) != str(rel).lower():
        return "the path must be lowercase (the path is the repo's identity)"
    if not name.endswith(".yaml"):
        return "only `.yaml` files are read (editor and backup files are not ignored: remove it)"
    stem = name.removesuffix(".yaml")
    if not OWNER.fullmatch(owner):
        return f"{owner!r} is not a GitHub owner name"
    if stem in (".", "..") or not STEM.fullmatch(stem) or stem.endswith(".git"):
        return f"{stem!r} is not a repo name"
    return None


def load_tree(directory: str | Path) -> Tree:
    """Load and check every file. Raises `TreeError` listing every per-file problem found."""
    base = Path(directory)
    problems: list[Problem] = []
    root: Root | None = None
    repos: dict[str, RepoFile] = {}

    for p in sorted(base.iterdir()) if base.is_dir() else []:
        if p.name not in KNOWN or p.is_symlink():  # an entry nobody reads is a typo or a smuggled file, not something to ship in a release
            problems.append(Problem(p.name, "", "a symlink is not allowed in a policy tree" if p.is_symlink() else f"unknown entry: a policy tree holds only {', '.join(sorted(KNOWN))}"))
    rp = base / "broker.yaml"
    if rp.is_symlink():
        pass  # reported above
    elif not rp.is_file():
        problems.append(Problem("broker.yaml", "", "the root file is missing"))
    else:
        data, errs = _read(rp, "broker.yaml")
        problems += errs
        if not errs:
            try:
                root = Root.model_validate(data)
            except ValidationError as e:
                problems += _problems("broker.yaml", e, False)

    rdir = base / "repos"
    for p in sorted(rdir.rglob("*") if rdir.is_dir() and not rdir.is_symlink() else []):
        if p.is_dir() and not p.is_symlink():
            continue  # its files are checked; an empty directory is harmless
        rel = p.relative_to(rdir)
        shown = f"repos/{rel}"
        if (why := _check_path(rel, p)):
            problems.append(Problem(shown, "", why))
            continue
        name = f"{rel.parts[0]}/{rel.parts[1].removesuffix('.yaml')}"
        data, errs = _read(p, shown)
        problems += errs
        if errs:
            continue
        try:
            repo = _REPO.validate_python(data)
        except ValidationError as e:
            problems += _problems(shown, e, True)
            continue
        if repo.repo is not None and repo.repo != name:
            problems.append(Problem(shown, "repo", f"{repo.repo!r} does not match the path {name!r}: remove the key or fix the path"))
            continue
        repos[name] = repo

    if problems or root is None:
        raise TreeError(problems)
    return Tree(root, repos)
