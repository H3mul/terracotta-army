import pathlib

import pytest
from typer.testing import CliRunner

from terracotta_general import CONTRACT_VERSION
from terracotta_general.cli import app
from terracotta_general.repo import parse_repo

runner = CliRunner()


def test_contract_version_matches_file():
    root = pathlib.Path(__file__).resolve().parents[2]
    assert int((root / "contract" / "VERSION").read_text()) == CONTRACT_VERSION


@pytest.mark.parametrize("bad", ["", "a", "a/b/c", "a/b.git", "-a/b", "a/..", "a b/c"])
def test_parse_repo_rejects(bad):
    with pytest.raises(ValueError):
        parse_repo(bad)


def test_parse_repo_accepts():
    assert parse_repo("octo-org/my.repo_1") == "octo-org/my.repo_1"


def test_repo_arguments_are_validated_before_the_daemon_is_asked():
    assert runner.invoke(app, ["grant", "write", "not-a-repo"]).exit_code == 2  # usage error
    assert runner.invoke(app, ["grant", "write", "octo/repo", "soon"]).exit_code == 2
    assert runner.invoke(app, ["setup", "not-a-repo"]).exit_code == 2
    r = runner.invoke(app, ["check", "a/b/c"])
    assert r.exit_code != 0 and "not an owner/repo" in r.output


def test_policy_check_validates_offline(tmp_path):
    f = tmp_path / "b.yaml"
    for text, code in (('read: {standing: {allow: ["${TA_ADMIN,,}/x"]}}', 0), ("read: {nonsense: 1}", 1),
                       ("read: [unclosed", 1)):
        f.write_text(text)
        assert runner.invoke(app, ["policy", "check", str(f)]).exit_code == code, text
    assert runner.invoke(app, ["policy", "check", str(tmp_path / "missing")]).exit_code == 1


def test_policy_check_names_the_gate_rule_that_refused_an_entry(tmp_path):
    """ta-git-gate 3.1: the message says what is wrong and carries the rule id, not just "1 validation error"."""
    f = tmp_path / "p.yaml"
    f.write_text("write: {push: {allow: [o/x], gate: [o/x]}}")
    r = runner.invoke(app, ["policy", "check", str(f)])
    assert r.exit_code == 1 and "write.push" in r.output and "[gate-in-push-list]" in r.output, r.output
    f.write_text("critical: [o/x]\nwrite: {push: {gate: [o/x]}}")
    r = runner.invoke(app, ["policy", "check", str(f)])
    assert r.exit_code == 1 and "[gate-critical]" in r.output, r.output
