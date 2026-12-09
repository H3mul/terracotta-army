"""ta-policy-tree 6.11, 10.5: the `outcome` rule reads the tree; `agent-paths` is gone (a policy repo agents may reach is a `GitRepo` with `paths`)."""

from __future__ import annotations

from pathlib import Path

from factory import policy_set, write_tree
from typer.testing import CliRunner

from terracotta_general.cli import app
from terracotta_general.policy_tree.ci import outcome_violations
from terracotta_general.policy_tree.loader import Tree


def tree(**repos) -> Tree:
    p = policy_set(**repos)
    return Tree(p.broker, p.repos)


NOPUSH = {"grants": {"push": {"enabled": False}}}
T = tree(**{"h3mul/a": {}, "octo/x": NOPUSH})


def test_members_with_push_enabled_pass_whatever_the_case():
    assert outcome_violations(T, {"workflows/w.yaml": "outcome: code\nrepos: [H3mul/a]\n"}) == []


def test_a_member_with_push_off_or_a_non_member_is_refused():
    bad = outcome_violations(T, {"apps/x.yaml": "outcome: code\nrepo: octo/x\n", "workflows/w.yaml": "outcome: code\nrepos:\n  - h3mul/a\n  - h3mul/b\n"})
    assert len(bad) == 2 and "octo/x" in bad[0] and "h3mul/b" in bad[1]


def test_none_or_missing_outcome_is_not_checked_and_bad_yaml_is_reported():
    assert outcome_violations(T, {"w/n.yaml": "outcome: none\nrepo: z/z\n", "w/m.yaml": "repo: z/z\n", "w/e.yaml": "- a\n"}) == []
    assert "unreadable" in outcome_violations(T, {"w/b.yaml": "a: [\n"})[0]


def test_the_command_runs_against_a_tree(tmp_path: Path):
    write_tree(tmp_path / "policy", None, **{"h3mul/a": {}})
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps/x.yaml").write_text("outcome: code\nrepo: h3mul/b\n")
    r = CliRunner().invoke(app, ["policy", "outcome", str(tmp_path / "policy"), str(tmp_path / "apps")])
    assert r.exit_code == 1 and "h3mul/b" in r.output
    (tmp_path / "apps/x.yaml").write_text("outcome: code\nrepo: h3mul/a\n")
    assert CliRunner().invoke(app, ["policy", "outcome", str(tmp_path / "policy"), str(tmp_path / "apps")]).exit_code == 0


def test_agent_paths_is_gone():
    assert CliRunner().invoke(app, ["policy", "agent-paths", "p", "a", "b"]).exit_code == 2
    assert CliRunner().invoke(app, ["policy", "migrate", "a", "b"]).exit_code == 2
