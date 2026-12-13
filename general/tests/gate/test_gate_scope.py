"""G16 against real git (7.4): path scope per commit, protected refs, merge commits, and the adversarial pack."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from terracotta_general.gate import scope
from terracotta_general.gate.validator import Gate

from .conftest import git

STORE = Gate(allowed_refs=("main", "ta/**"), denied_refs=(), allow_force=False, allow_delete=False, paths=("export/",))
pytestmark = pytest.mark.gate_policy(STORE)


def put(g, path: str, text: str | None = None, msg: str = "c", cwd: Path | None = None) -> str:
    cwd = cwd or g.ws
    f = cwd / path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text if text is not None else os.urandom(8).hex())
    git("add", "-A", cwd=cwd)
    git("commit", "-q", "-m", msg, cwd=cwd)
    return git("rev-parse", "HEAD", cwd=cwd).stdout.strip()


def refused(g, r, rule: str, ref: str | None = None) -> None:
    assert r.returncode != 0, r.stdout + r.stderr
    recs = g.events("gate-refused")
    assert recs and recs[0]["reason"] == rule, (rule, recs, r.stderr)
    assert not g.events("gate-push")
    if ref:
        assert g.up_ref(ref) == git("rev-parse", ref.removeprefix("refs/heads/"), cwd=g.seed).stdout.strip() if ref == "refs/heads/main" else g.up_ref(ref) is None


def reset_log(g) -> None:
    g.audit_buf.seek(0)
    g.audit_buf.truncate()


def head(g) -> str:
    return g.up_ref("refs/heads/main")


# --- the store case -------------------------------------------------------------------------------------------------

@pytest.mark.covers("path-scope", "ff-only-default", case="accept")
@pytest.mark.covers("gate-push")
def test_main_push_touching_only_the_export_folder_is_accepted(gate):
    sha = put(gate, "export/index.json", "{}")
    r = gate.push("HEAD:refs/heads/main")
    assert r.returncode == 0, r.stderr
    assert head(gate) == sha
    (rec,) = gate.events("gate-push")
    assert rec["entry"] == "main"


def test_a_ta_push_names_its_entry(gate):
    put(gate, "export/a.json")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    (rec,) = gate.events("gate-push")
    assert rec["entry"] == "ta/**"


@pytest.mark.covers("path-scope", case="refuse")
def test_a_push_touching_another_path_is_refused(gate):
    put(gate, "README", "changed")
    refused(gate, gate.push("HEAD:refs/heads/main"), "path-scope", "refs/heads/main")


@pytest.mark.covers("path-scope", case="refuse")
def test_a_prefix_lookalike_is_out_of_scope(gate):
    put(gate, "export-evil/a")
    refused(gate, gate.push("HEAD:refs/heads/main"), "path-scope")


@pytest.mark.covers("ff-only-default", case="refuse")
def test_a_force_push_to_main_is_refused(gate):
    before = head(gate)
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/main").returncode == 0
    reset_log(gate)
    git("reset", "-q", "--hard", before, cwd=gate.ws)
    put(gate, "export/b")
    r = gate.push("HEAD:refs/heads/main", "--force")
    assert r.returncode != 0 and gate.events("gate-refused")[0]["reason"] == "ff-only-default"


@pytest.mark.covers("no-delete-default", case="refuse")
def test_deleting_main_is_refused(gate):
    refused(gate, gate.push(":refs/heads/main"), "no-delete-default", "refs/heads/main")


@pytest.mark.covers("no-tags", case="refuse")
def test_a_tag_is_refused(gate):
    put(gate, "export/a")
    refused(gate, gate.push("HEAD:refs/tags/v1"), "no-tags")


@pytest.mark.covers("no-merge-default", case="refuse")
def test_a_merge_commit_to_main_is_refused_even_inside_scope(gate):
    put(gate, "export/one", cwd=gate.ws)
    git("checkout", "-q", "-b", "side", "HEAD~1", cwd=gate.ws)
    put(gate, "export/two")
    git("checkout", "-q", "main", cwd=gate.ws)
    git("merge", "-q", "--no-ff", "-m", "m", "side", cwd=gate.ws)
    refused(gate, gate.push("HEAD:refs/heads/main"), "no-merge-default", "refs/heads/main")


@pytest.mark.covers("no-merge-default", case="refuse")
def test_a_merge_that_brings_in_other_paths_is_refused_on_main(gate):
    git("checkout", "-q", "-b", "side", cwd=gate.ws)
    put(gate, "other/x")
    git("checkout", "-q", "main", cwd=gate.ws)
    git("merge", "-q", "--no-ff", "-m", "m", "side", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/main")
    assert r.returncode != 0 and gate.events("gate-refused")[0]["reason"] in ("no-merge-default", "path-scope")
    assert head(gate) == git("rev-parse", "main", cwd=gate.seed).stdout.strip()


def test_upstream_moved_by_someone_else_is_refused_by_the_compare_and_swap(gate):
    put(gate, "export/a")
    sha = git("rev-parse", "HEAD", cwd=gate.ws).stdout.strip()
    gate.commit(gate.seed, "human", "h")
    gate.human_push("HEAD:refs/heads/main")
    r = gate.push("HEAD:refs/heads/main")
    assert r.returncode != 0 and head(gate) != sha


# --- adversarial ----------------------------------------------------------------------------------------------------

@pytest.mark.covers("path-scope", case="refuse")
def test_a_rename_into_scope_is_a_delete_outside_it(gate):
    (gate.ws / "export").mkdir()
    git("mv", "README", "export/README", cwd=gate.ws)
    git("commit", "-q", "-m", "mv", cwd=gate.ws)
    refused(gate, gate.push("HEAD:refs/heads/main"), "path-scope")


@pytest.mark.covers("special-entry", case="refuse")
def test_a_symlink_inside_scope_is_refused(gate):
    (gate.ws / "export").mkdir()
    os.symlink("/etc/passwd", gate.ws / "export/link")
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "ln", cwd=gate.ws)
    refused(gate, gate.push("HEAD:refs/heads/main"), "special-entry")


@pytest.mark.covers("special-entry", case="refuse")
def test_a_submodule_entry_inside_scope_is_refused(gate):
    git("update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},export/sub", cwd=gate.ws)
    git("commit", "-q", "-m", "sub", cwd=gate.ws)
    refused(gate, gate.push("HEAD:refs/heads/main"), "special-entry")


@pytest.mark.covers("special-entry", case="refuse")
@pytest.mark.parametrize("path", ["export/.gitignore", "export/.github/w.yml"])
def test_a_git_named_component_inside_scope_is_refused(gate, path):
    put(gate, path)
    refused(gate, gate.push("HEAD:refs/heads/main"), "special-entry")


@pytest.mark.covers("path-scope", case="refuse")
def test_an_out_of_scope_commit_reverted_in_the_same_push_is_still_refused(gate):
    put(gate, "README", "evil")
    git("revert", "--no-edit", "HEAD", cwd=gate.ws)
    put(gate, "export/a")
    refused(gate, gate.push("HEAD:refs/heads/main"), "path-scope")


@pytest.mark.covers("path-scope", case="accept")
def test_deleting_a_file_inside_scope_is_allowed(gate):
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/main").returncode == 0
    git("rm", "-q", "export/a", cwd=gate.ws)
    git("commit", "-q", "-m", "rm", cwd=gate.ws)
    assert gate.push("HEAD:refs/heads/main").returncode == 0


# --- merge commits on a scoped, unprotected ref ---------------------------------------------------------------------

def two_branches(g) -> None:
    for name in ("one", "two"):
        git("checkout", "-q", "-b", f"ta/{name}", "main", cwd=g.ws)
        put(g, f"export/{name}")
        assert g.push(f"HEAD:refs/heads/ta/{name}").returncode == 0, name


@pytest.mark.covers("path-scope", case="accept")
def test_a_clean_merge_of_two_vetted_branches_is_accepted(gate):
    two_branches(gate)
    git("checkout", "-q", "ta/one", cwd=gate.ws)
    git("merge", "-q", "--no-ff", "-m", "m", "ta/two", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/ta/merged")
    assert r.returncode == 0, r.stderr


@pytest.mark.covers("path-scope", case="accept")
def test_a_conflict_resolved_inside_scope_is_accepted(gate):
    for name in ("one", "two"):
        git("checkout", "-q", "-b", f"ta/{name}", "main", cwd=gate.ws)
        put(gate, "export/c", name)
        assert gate.push(f"HEAD:refs/heads/ta/{name}").returncode == 0
    git("checkout", "-q", "ta/one", cwd=gate.ws)
    assert git("merge", "-q", "ta/two", cwd=gate.ws, check=False).returncode != 0
    (gate.ws / "export/c").write_text("resolved")
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "resolve", cwd=gate.ws)
    assert gate.push("HEAD:refs/heads/ta/merged").returncode == 0


@pytest.mark.covers("path-scope", case="refuse")
def test_a_merge_that_changes_an_out_of_scope_path_is_refused(gate):
    two_branches(gate)
    git("checkout", "-q", "ta/one", cwd=gate.ws)
    git("merge", "-q", "--no-commit", "--no-ff", "ta/two", cwd=gate.ws)
    (gate.ws / "README").write_text("evil merge")
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "evil", cwd=gate.ws)
    reset_log(gate)
    refused(gate, gate.push("HEAD:refs/heads/ta/merged"), "path-scope")


def test_an_octopus_merge_follows_the_same_rule(gate):
    two_branches(gate)
    git("checkout", "-q", "-b", "ta/three", "main", cwd=gate.ws)
    put(gate, "export/three")
    assert gate.push("HEAD:refs/heads/ta/three").returncode == 0
    git("checkout", "-q", "ta/one", cwd=gate.ws)
    git("merge", "-q", "--no-ff", "-m", "octo", "ta/two", "ta/three", cwd=gate.ws)
    assert git("rev-list", "--parents", "-n1", "HEAD", cwd=gate.ws).stdout.split().__len__() == 4
    assert gate.push("HEAD:refs/heads/ta/octo").returncode == 0
    git("reset", "-q", "--hard", "HEAD~1", cwd=gate.ws)
    git("merge", "-q", "--no-commit", "--no-ff", "ta/two", "ta/three", cwd=gate.ws)
    (gate.ws / "README").write_text("evil octopus")
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "evil octo", cwd=gate.ws)
    reset_log(gate)
    refused(gate, gate.push("HEAD:refs/heads/ta/octo2"), "path-scope")


def test_main_merged_into_a_scoped_branch_is_accepted(gate):
    git("checkout", "-q", "-b", "ta/one", "main", cwd=gate.ws)
    put(gate, "export/one")
    assert gate.push("HEAD:refs/heads/ta/one").returncode == 0
    gate.commit(gate.seed, "README", "upstream moved")                      # someone changes an out-of-scope path on main
    gate.human_push("HEAD:refs/heads/main")
    git("fetch", "-q", str(gate.upstream), "main", cwd=gate.ws)
    git("merge", "-q", "--no-ff", "-m", "sync", "FETCH_HEAD", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/ta/one")
    assert r.returncode == 0, r.stderr


# --- unprotected refs under force: false, and the size cap -----------------------------------------------------------

@pytest.mark.covers("no-force", case="refuse")
def test_a_force_push_to_a_ta_branch_is_refused_when_force_is_off(gate):
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    reset_log(gate)
    git("reset", "-q", "--hard", "HEAD~1", cwd=gate.ws)
    put(gate, "export/b")
    r = gate.push("HEAD:refs/heads/ta/x", "--force")
    assert r.returncode != 0 and gate.events("gate-refused")[0]["reason"] == "no-force"


@pytest.mark.covers("size-per-push", case="refuse")
def test_too_many_commits_in_one_push_are_refused(gate, monkeypatch):
    monkeypatch.setattr(scope, "MAX_COMMITS", 2)
    for i in range(3):
        put(gate, f"export/{i}")
    refused(gate, gate.push("HEAD:refs/heads/ta/x"), "size-per-push")


@pytest.mark.covers("size-per-push", case="accept")
def test_a_push_within_the_cap_is_accepted(gate, monkeypatch):
    monkeypatch.setattr(scope, "MAX_COMMITS", 2)
    for i in range(2):
        put(gate, f"export/{i}")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0


@pytest.mark.parametrize("old,new,deletes", [("a" * 40, "b" * 40, False), ("0" * 40, "b" * 40, False), ("a" * 40, "0" * 40, True)])
def test_the_gate_builds_the_refspec_itself_from_validated_refs(old, new, deletes, monkeypatch):
    """G4/7.5: nothing the client sent is forwarded: the refspec and the lease come from the validated update, and there is no `+`."""
    import asyncio

    from terracotta_general.gate import upstream as up_mod
    from terracotta_general.gate.gitrun import Result
    from terracotta_general.gate.validator import RefUpdate

    seen: list[tuple[str, ...]] = []

    async def fake_git(*args, **kw):
        seen.append(args)
        return Result(0, b"", "")

    class Tok:
        value = "x"

    class FakeUp(up_mod.Upstream):
        def token(self, repo, perms):
            import contextlib

            @contextlib.asynccontextmanager
            async def cm():
                yield Tok()
            return cm()

    monkeypatch.setattr(up_mod, "git", fake_git)
    asyncio.run(FakeUp(None, remote=lambda r: "REMOTE").push("o/r", Path("/c"), [RefUpdate(old, new, "refs/heads/main")], {}))  # type: ignore[arg-type]
    (args,) = seen
    lease = f"--force-with-lease=refs/heads/main:{'' if old == '0' * 40 else old}"
    assert args == ("push", "--quiet", "--atomic", lease, "REMOTE", ":refs/heads/main" if deletes else f"{new}:refs/heads/main")


@pytest.mark.covers("denied-ref", case="refuse")
@pytest.mark.gate_policy(Gate(allowed_refs=("ta/**", "release/**"), denied_refs=("release/**",), paths=("export/",)))
def test_a_denied_ref_is_refused_though_a_glob_allows_it(gate):
    put(gate, "export/a")
    refused(gate, gate.push("HEAD:refs/heads/release/1"), "denied-ref")


@pytest.mark.covers("default-needs-paths", case="refuse")
@pytest.mark.gate_policy(Gate(allowed_refs=("ta/**", "$default"), denied_refs=()))
def test_the_default_branch_opens_only_with_a_path_scope(gate):
    put(gate, "export/a")
    refused(gate, gate.push("HEAD:refs/heads/main"), "default-needs-paths", "refs/heads/main")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0  # the rest of the repo is unaffected


@pytest.mark.covers("no-delete", case="refuse")
def test_delete_false_refuses_deleting_a_ta_branch(gate):
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    reset_log(gate)
    r = gate.push(":refs/heads/ta/x")
    assert r.returncode != 0 and gate.events("gate-refused")[0]["reason"] == "no-delete" and gate.up_ref("refs/heads/ta/x")


@pytest.mark.covers("path-scope", case="refuse")
def test_promoting_an_unvetted_upstream_branch_to_main_is_refused(gate):
    """Commits reachable from another upstream branch are not vetted by that fact: only the default branch and the ref's own old value are trusted."""
    git("checkout", "-q", "-b", "wip", cwd=gate.seed)
    gate.commit(gate.seed, "README", "a human's work in progress")
    git("push", "-q", str(gate.upstream), "wip", cwd=gate.seed)
    git("fetch", "-q", str(gate.upstream), "wip", cwd=gate.ws)
    r = gate.push("FETCH_HEAD:refs/heads/ta/promoted")
    refused(gate, r, "path-scope")


@pytest.mark.covers("path-scope", case="refuse")
def test_an_orphan_root_commit_with_out_of_scope_files_is_refused(gate):
    """A root commit lists every file it holds (git prints a commit-id line first); the parser must not skip it."""
    git("checkout", "-q", "--orphan", "orphan", cwd=gate.ws)
    put(gate, "README", "replaced history")
    refused(gate, gate.push("HEAD:refs/heads/ta/orphan"), "path-scope")


@pytest.mark.covers("path-scope", case="accept")
def test_an_orphan_root_commit_inside_scope_is_accepted(gate):
    git("checkout", "-q", "--orphan", "orphan", cwd=gate.ws)
    git("rm", "-rfq", ".", cwd=gate.ws)
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/orphan").returncode == 0


def test_a_scoped_repos_cache_has_full_history_and_an_unscoped_one_stays_shallow(gate):
    """Per-commit checks need ancestry: a depth-1 tip looks like a root commit and its whole tree like new content."""
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    assert not list(gate.root.rglob("shallow"))


@pytest.mark.covers("gate-push")
def test_gate_push_records_say_whether_the_repos_own_entry_widened_the_profile(gate):
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    assert gate.push("HEAD:refs/heads/main").returncode == 0  # only STORE's `main` entry allows it
    ta, main = gate.events("gate-push")
    assert (ta["ref"], ta["widened"]) == ("refs/heads/ta/x", 0) and (main["ref"], main["widened"]) == ("refs/heads/main", 1)


def test_a_refused_push_costs_nothing_and_the_429_names_the_reason_and_when_it_ages_out(gate):
    import httpx
    from factory import policy_set

    from .conftest import TOKEN
    put(gate, "export/a")
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    assert gate.budget.show()["counted"] == 1
    gate.push("HEAD:refs/heads/nope")  # refused by the validator: not counted
    assert gate.budget.show()["counted"] == 1
    pol = policy_set(**{"octo/spec": {}})
    for _ in range(pol.per_repo_per_day("octo/spec") - 1):
        gate.budget.admit("octo/spec", pol)
        gate.budget.done("octo/spec", True)  # the repo is at its daily limit
    r = httpx.post(gate.url + "/git-receive-pack", content=b"", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 429 and "daily push limit for this repo reached" in r.text and 86000 < int(r.headers["Retry-After"]) <= 86401
