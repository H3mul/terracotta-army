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
    assert runner.invoke(app, ["revoke", "not-a-repo"]).exit_code == 2  # usage error
    assert runner.invoke(app, ["setup", "not-a-repo"]).exit_code == 2
    assert runner.invoke(app, ["grant", "read", "octo/repo"]).exit_code == 2  # the command is gone: membership replaced grants
    r = runner.invoke(app, ["check", "a/b/c"])
    assert r.exit_code != 0 and "not an owner/repo" in r.output


def test_policy_validate_checks_a_tree_offline(tmp_path):
    from factory import write_tree
    write_tree(tmp_path, None, **{"octo/x": {}})
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 0 and "ok: 1 member repos" in r.output
    (tmp_path / "repos" / "bad.yaml").write_text("schema: 1\nkind: GitRepo\nmetadata: {name: bad}\nrepo: github.com/octo/x\n")
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 1 and "[repo-once]" in r.output, r.output


def test_policy_schema_writes_a_file_per_kind(tmp_path):
    r = runner.invoke(app, ["policy", "schema", str(tmp_path)])
    assert r.exit_code == 0 and sorted(p.name for p in tmp_path.iterdir()) == ["git-broker.schema.json", "git-repo.schema.json", "workspace-tool.schema.json"]
