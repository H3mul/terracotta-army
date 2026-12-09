"""ta-policy-tree 6.10, 6.11: the `outcome` and `agent-paths` rules, read from the tree."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from factory import policy_set
from typer.testing import CliRunner

from terracotta_general.cli import app
from terracotta_general.policy_tree.ci import agent_patterns, outcome_violations, path_violations
from terracotta_general.policy_tree.loader import Tree


def tree(**repos) -> Tree:
    p = policy_set(**repos)
    return Tree(p.root, p.repos)


T = tree(**{"h3mul/a": {"tier": "standard"}, "octo/x": {"tier": "gate"}, "h3mul/crit": {"tier": "critical"}})


def test_listed_names_pass_and_critical_counts():
    assert outcome_violations(T, {"workflows/w.yaml": "outcome: code\nrepos: [H3mul/a, h3mul/crit]\n"}) == []


def test_a_gate_or_unlisted_repo_is_refused():
    bad = outcome_violations(T, {"apps/x.yaml": "outcome: code\nrepo: octo/x\n", "workflows/w.yaml": "outcome: code\nrepos:\n  - h3mul/a\n  - h3mul/b\n"})
    assert len(bad) == 2 and "octo/x" in bad[0] and "h3mul/b" in bad[1]


def test_none_or_missing_outcome_is_not_checked_and_bad_yaml_is_reported():
    assert outcome_violations(T, {"w/n.yaml": "outcome: none\nrepo: z/z\n", "w/m.yaml": "repo: z/z\n", "w/e.yaml": "- a\n"}) == []
    assert "unreadable" in outcome_violations(T, {"w/b.yaml": "a: [\n"})[0]


def raw(mode: str, status: str, *names: str) -> str:
    return f":100644 {mode} a b {status}\t" + "\t".join(names)


P = agent_patterns(T)


def test_allowed_areas_pass_including_capabilities():
    for f in ("workflows/w.yaml", "apps/x.yaml", "capabilities/c.md"):
        assert path_violations(raw("100644", "M", f), P) == [], f


def test_the_tree_root_files_ci_and_removed_areas_fail():
    for f in ("policy/broker.yaml", "policy/repos/o/r.yaml", "schema/root.schema.json", "README.md", ".github/workflows/x.yml", "tools/x.py", "egress/workspace.toml"):
        assert len(path_violations(raw("100644", "M", f), P)) == 1, f


def test_rename_counts_its_source_and_symlinks_and_submodules_are_denied():
    assert len(path_violations(raw("100644", "R100", "policy/broker.yaml", "apps/broker.yaml"), P)) == 1
    assert len(path_violations(raw("120000", "A", "apps/link"), P)) == 1
    assert len(path_violations(raw("160000", "A", "apps/sub"), P)) == 1


def test_the_policy_file_lists_the_paths_and_the_floor_holds():
    assert agent_patterns(tree(**{"o/p": {"tier": "policy", "paths": ["apps/**"]}})) == ["apps/**"]
    for bad in ("policy/", "policy/broker.yaml", "schema/", "ENGINE_REF", "tools/**", ".github/workflows/x.yml"):
        with pytest.raises(ValueError, match="policy-paths-floor|never write"):
            policy_set(**{"o/p": {"tier": "policy", "paths": ["apps/**", bad]}})


def test_the_commands_run_against_a_tree_and_a_git_diff(tmp_path: Path):
    (tmp_path / "policy/repos/h3mul").mkdir(parents=True)
    (tmp_path / "policy/broker.yaml").write_text("schema: 1\ngate: {defaults: {refs: [ta/**], protected: [$default], force: false, delete: false}}\n")
    (tmp_path / "policy/repos/h3mul/a.yaml").write_text("schema: 1\ntier: standard\n")
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps/x.yaml").write_text("outcome: code\nrepo: h3mul/b\n")
    r = CliRunner().invoke(app, ["policy", "outcome", str(tmp_path / "policy"), str(tmp_path / "apps")])
    assert r.exit_code == 1 and "h3mul/b" in r.output

    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)

    git("init", "-q", "-b", "main"); git("add", "-A"); git("commit", "-qm", "base")
    (tmp_path / "apps/y.yaml").write_text("a: 1\n"); (tmp_path / "policy/broker.yaml").write_text("x\n"); git("add", "-A"); git("commit", "-qm", "head"); git("checkout", "-q", "--detach", "HEAD~1")  # the BASE checkout, head only a ref
    import os
    cwd = os.getcwd(); os.chdir(tmp_path)
    try:
        r = CliRunner().invoke(app, ["policy", "agent-paths", "policy", "HEAD", "main"])
    finally:
        os.chdir(cwd)
    assert r.exit_code == 1 and "policy/broker.yaml" in r.output and "apps/y.yaml" not in r.output
