"""Branch hygiene (ta-workspace-pod 8.2-8.4): prune, the base-clone commit hook, the status WARN."""

import json

from test_provenance import HOOKS, git, repo_with_system_config
from test_ws_commands import Rig, sh


def rig_with_checkout(tmp):
    rig = Rig(tmp)
    up = rig.up / "o.git"
    sh("git", "init", "-q", "--bare", "-b", "main", str(up))
    seed = tmp / "seed"
    sh("git", "clone", "-q", str(up), str(seed), env=rig.env)
    rig.git(seed, "commit", "--allow-empty", "-qm", "one")
    rig.git(seed, "push", "-q", "origin", "main")
    d = rig.root / "dev" / "app"
    sh("git", "clone", "-q", str(up), str(d), env=rig.env)
    return rig, up, d


def test_prune_lists_then_deletes_only_finished_branches(tmp_path):
    rig, up, d = rig_with_checkout(tmp_path)
    for b in ("ta/done", "ta/gone", "ta/wip"):
        rig.git(d, "switch", "-q", "-c", b, "origin/main")
        rig.git(d, "commit", "--allow-empty", "-qm", b)
    rig.git(d, "switch", "-q", "ta/done")
    rig.git(d, "push", "-q", "origin", "ta/done:main")  # merged: its tip is now on main
    rig.git(d, "push", "-q", "origin", "ta/gone")  # pushed, then the remote branch is deleted
    sh("git", "-C", str(up), "branch", "-D", "ta/gone")
    rig.git(d, "switch", "-q", "main")
    r = rig.ws("repo", "prune", "app", cwd=rig.root)
    assert "would delete ta/done (merged into origin/main)" in r.stdout and "would delete ta/gone (its remote branch is gone)" in r.stdout
    assert "ta/wip" not in r.stdout and "ta/done" in rig.git(d, "branch")  # dry run by default
    rig.ws("repo", "prune", "app", "--delete", cwd=rig.root)
    left = rig.git(d, "branch", "--format=%(refname:short)").split()
    assert sorted(left) == ["main", "ta/wip"]


def test_prune_keeps_a_gone_branch_with_unpushed_commits(tmp_path):
    rig, up, d = rig_with_checkout(tmp_path)
    rig.git(d, "switch", "-q", "-c", "ta/x", "origin/main")
    rig.git(d, "commit", "--allow-empty", "-qm", "a")
    rig.git(d, "push", "-q", "origin", "ta/x")
    rig.git(d, "commit", "--allow-empty", "-qm", "b")  # never pushed
    sh("git", "-C", str(up), "branch", "-D", "ta/x")
    rig.git(d, "switch", "-q", "main")
    r = rig.ws("repo", "prune", "app", "--delete", cwd=rig.root)
    assert "keep ta/x" in r.stdout and "ta/x" in rig.git(d, "branch")


def test_status_lists_stale_branches(tmp_path):
    rig, up, d = rig_with_checkout(tmp_path)
    rig.git(d, "branch", "ta/empty")  # nothing on it: contained in main
    out = json.loads(rig.ws("status", "--json", cwd=rig.root).stdout)
    assert out["repos"][0]["stale"] == ["ta/empty"]


def test_the_default_branch_of_a_base_clone_takes_no_commits(tmp_path):
    repo, env = repo_with_system_config(tmp_path)
    ws_root = tmp_path / "root"
    base = ws_root / "dev" / "app"
    base.parent.mkdir(parents=True)
    repo.rename(base)
    env = {**env, "WS_ROOT": str(ws_root)}
    git(base, "symbolic-ref", "HEAD", "refs/heads/main", env=env)
    r = git(base, "commit", "-q", "--allow-empty", "-m", "x", env=env)
    assert r.returncode != 0 and "ws repo start app ta/TOPIC" in r.stderr
    git(base, "switch", "-q", "-c", "ta/t", env=env)
    assert git(base, "commit", "-q", "--allow-empty", "-m", "x", env=env).returncode == 0
    elsewhere = tmp_path / "other"
    elsewhere.mkdir()
    git(elsewhere, "init", "-q", "-b", "main", env=env)
    assert git(elsewhere, "commit", "-q", "--allow-empty", "-m", "x", env=env).returncode == 0  # not a base clone
