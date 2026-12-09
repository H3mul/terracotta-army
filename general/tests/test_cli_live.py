import asyncio

import pytest
from rig import make_rig
from starlette.testclient import TestClient
from typer.testing import CliRunner

from terracotta_general import cli
from terracotta_general.api import admin_app

runner = CliRunner()


@pytest.fixture
def broker(monkeypatch, tmp_path):
    log_file = tmp_path / "audit.log"
    r = make_rig(tmp_path, sinks=[log_file.open("a")], **{"octo/mine": {}, "octo/closed": {"grants": {"read": {"enabled": False}}}})
    monkeypatch.setattr(cli, "admin_client", lambda: TestClient(admin_app(r.broker), base_url="http://broker"))
    return r.broker, log_file


def test_status_check_revoke_flow(broker):
    b, _ = broker
    r = runner.invoke(cli.app, ["status"])
    assert "2 member repos" in r.output and "live read tokens: 0" in r.output
    assert "audit: " in r.output and "records, last hash" in r.output
    asyncio.run(b.reads.token_for("octo/mine"))
    assert "octo/mine" in runner.invoke(cli.app, ["status"]).output
    r = runner.invoke(cli.app, ["check", "octo/mine"])
    assert "member    yes" in r.output and "read token held: True" in r.output
    r = runner.invoke(cli.app, ["check", "octo/closed"])
    assert "switches `read` off" in r.output
    r = runner.invoke(cli.app, ["revoke", "octo/mine"])
    assert "revoked 1 read token(s)" in r.output


def test_setup_refuses_a_repo_that_is_not_readable(broker):
    assert runner.invoke(cli.app, ["setup", "octo/mine"]).exit_code == 0
    r = runner.invoke(cli.app, ["setup", "stranger/x"])
    assert r.exit_code == 1


def test_unreachable_daemon(monkeypatch):
    monkeypatch.setenv("TG_ADMIN_SOCKET", "/nonexistent.sock")
    r = runner.invoke(cli.app, ["status"])
    assert r.exit_code == 1 and "broker not reachable" in r.output


def test_log_verify_and_tamper(broker):
    b, log_file = broker
    asyncio.run(b.reads.token_for("octo/mine"))
    r = runner.invoke(cli.app, ["log", "--verify", "--file", str(log_file)])
    assert r.exit_code == 0 and "chain ok" in r.output
    r = runner.invoke(cli.app, ["log", "--file", str(log_file), "--since", "5m"])
    assert '"event":"grant"' in r.output
    lines = log_file.read_text().splitlines()
    log_file.write_text("\n".join(lines[1:]) + "\n")  # head cut (tail cuts are undetectable)
    r = runner.invoke(cli.app, ["log", "--verify", "--file", str(log_file)])
    assert r.exit_code == 1 and "CHAIN BROKEN" in r.output
