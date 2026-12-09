"""The git-backed rules (`scope.check_scope`) at unit level: a plain repo, commits left dangling so `rev-list --not --all` sees them as new."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from terracotta_general.gate import scope
from terracotta_general.gate.validator import Gate, RefUpdate

from .conftest import git

STORE = Gate(allowed_refs=("main", "ta/**"), denied_refs=(), allow_force=False, allow_delete=False, paths=("export/",))


class Repo:
    def __init__(self, path: Path):
        self.path = path
        git("init", "-q", "-b", "main", str(path))
        self.base = self.commit("README", "hi")

    def commit(self, name: str, text: str = "x", parent: str | None = None, extra: dict[str, str] | None = None) -> str:
        """A commit on top of `parent` (default: main), left unreferenced."""
        git("checkout", "-q", "--detach", parent or "main", cwd=self.path) if (parent or self._has_main()) else None
        f = self.path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text + os.urandom(4).hex())
        for k, v in (extra or {}).items():
            (self.path / k).write_text(v)
        git("add", "-A", cwd=self.path)
        git("commit", "-q", "-m", "c", cwd=self.path)
        sha = git("rev-parse", "HEAD", cwd=self.path).stdout.strip()
        if not parent and not self._has_main():
            git("branch", "-q", "-f", "main", sha, cwd=self.path)
        self.rest()
        return sha

    def rest(self) -> None:
        """`--all` includes HEAD, so park it on main: the new commits must be reachable from no ref."""
        git("checkout", "-q", "--detach", "main", cwd=self.path)

    def _has_main(self) -> bool:
        return git("rev-parse", "-q", "--verify", "main", cwd=self.path, check=False).returncode == 0

    def check(self, old: str, new: str, ref: str = "refs/heads/main", gate: Gate = STORE):
        return asyncio.run(scope.check_scope([RefUpdate(old, new, ref)], gate, "main", self.path / ".git", {}))


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path / "r")


def test_a_commit_inside_scope_that_fast_forwards_is_accepted(repo):
    assert repo.check(repo.base, repo.commit("export/a")).ok


@pytest.mark.covers("path-scope", case="refuse")
def test_a_commit_outside_scope_is_refused(repo):
    v = repo.check(repo.base, repo.commit("other/a"))
    assert (v.ok, v.rule) == (False, "path-scope") and "other/a" in v.reason


@pytest.mark.covers("path-scope", case="refuse")
def test_an_out_of_scope_commit_hidden_under_a_later_one_is_still_seen(repo):
    bad = repo.commit("other/a")
    assert repo.check(repo.base, repo.commit("export/b", parent=bad)).rule == "path-scope"


@pytest.mark.covers("special-entry", case="refuse")
def test_a_symlink_a_gitlink_and_a_git_component_are_refused_inside_scope(repo):
    (repo.path / "export").mkdir()
    os.symlink("/etc/passwd", repo.path / "export/l")
    git("add", "-A", cwd=repo.path)
    git("commit", "-q", "-m", "ln", cwd=repo.path)
    link = git("rev-parse", "HEAD", cwd=repo.path).stdout.strip()
    repo.rest()
    assert repo.check(repo.base, link).rule == "special-entry"
    git("update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},export/sub", cwd=repo.path)
    git("commit", "-q", "-m", "sub", cwd=repo.path)
    sub = git("rev-parse", "HEAD", cwd=repo.path).stdout.strip()
    repo.rest()
    assert repo.check(repo.base, sub).rule == "special-entry"
    assert repo.check(repo.base, repo.commit("export/.github/w.yml")).rule == "special-entry"


@pytest.mark.covers("ff-only-default", case="refuse")
def test_a_protected_ref_must_fast_forward(repo):
    first = repo.commit("export/a")
    git("branch", "-q", "-f", "main", first, cwd=repo.path)
    sibling = repo.commit("export/b", parent=repo.base)
    assert repo.check(first, sibling).rule == "ff-only-default"
    assert repo.check(first, repo.commit("export/c", parent=first)).ok


@pytest.mark.covers("no-force", case="refuse")
def test_force_off_refuses_a_rewrite_of_an_unprotected_branch(repo):
    a = repo.commit("export/a")
    b = repo.commit("export/b", parent=repo.base)
    assert repo.check(a, b, "refs/heads/ta/x").rule == "no-force"
    assert repo.check(a, b, "refs/heads/ta/x", Gate(allowed_refs=("ta/**",), allow_force=True, paths=("export/",))).ok


@pytest.mark.covers("no-merge-default", case="refuse")
def test_a_merge_commit_on_a_protected_ref_is_refused_but_allowed_on_a_scoped_branch(repo):
    one, two = repo.commit("export/one"), repo.commit("export/two", parent=repo.base)
    git("checkout", "-q", "--detach", one, cwd=repo.path)
    git("merge", "-q", "--no-ff", "-m", "m", two, cwd=repo.path)
    merged = git("rev-parse", "HEAD", cwd=repo.path).stdout.strip()
    git("branch", "-q", "-f", "main", one, cwd=repo.path)
    repo.rest()
    assert repo.check(one, merged).rule == "no-merge-default"
    assert repo.check("0" * 40, merged, "refs/heads/ta/m").ok


@pytest.mark.covers("size-per-push", case="refuse")
def test_the_commit_cap(repo, monkeypatch):
    monkeypatch.setattr(scope, "MAX_COMMITS", 1)
    first = repo.commit("export/a")
    assert repo.check(repo.base, repo.commit("export/b", parent=first)).rule == "size-per-push"


@pytest.mark.covers("size-per-push", case="refuse")
def test_the_changed_path_cap(repo, monkeypatch):
    monkeypatch.setattr(scope, "MAX_PATHS", 1)
    sha = repo.commit("export/a", extra={"export/b": "y"})
    assert repo.check(repo.base, sha).rule == "size-per-push"


@pytest.mark.covers("path-scope", case="refuse")
def test_a_root_commit_is_listed_in_full(repo):
    git("checkout", "-q", "--orphan", "o", cwd=repo.path)
    (repo.path / "other").mkdir()
    (repo.path / "other/x").write_text("x")
    git("add", "-A", cwd=repo.path)
    git("commit", "-q", "-m", "root", cwd=repo.path)
    root = git("rev-parse", "HEAD", cwd=repo.path).stdout.strip()
    repo.rest()
    git("branch", "-D", "o", cwd=repo.path)
    assert repo.check("0" * 40, root, "refs/heads/ta/o").rule == "path-scope"
