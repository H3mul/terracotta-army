import os

import pytest
from test_ws_keys import load


@pytest.fixture
def sup(tmp_path, monkeypatch):
    m = load()
    monkeypatch.setattr(m, "PASEO_HOME", tmp_path / ".paseo")
    monkeypatch.setattr(m, "PASEO_PASSWORD_FILE", tmp_path / "paseo-password")
    monkeypatch.setattr(m, "LLM_FILE", tmp_path / "llm-token")
    return m


def test_paseo_waits_for_pairing_and_a_password(sup):
    assert not sup.paseo_ready()
    sup.PASEO_HOME.mkdir()
    (sup.PASEO_HOME / "daemon-keypair.json").write_text("{}")
    assert not sup.paseo_ready()  # paired, but no password mounted: the API would be open
    sup.PASEO_PASSWORD_FILE.write_text("pw\n")
    assert sup.paseo_ready()


def test_env_carries_the_files_into_the_daemon_only(sup, monkeypatch):
    sup.PASEO_PASSWORD_FILE.write_text("pw\n")
    sup.LLM_FILE.write_text("tok\n")
    monkeypatch.delenv("PASEO_PASSWORD", raising=False)
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    env = sup.paseo_env()
    assert (env["PASEO_PASSWORD"], env["CLAUDE_CODE_OAUTH_TOKEN"], env["PASEO_LISTEN"]) == ("pw", "tok", "127.0.0.1:6767")
    assert "PASEO_PASSWORD" not in os.environ and "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ  # not the supervisor's


def test_prepare_sets_the_hardening_and_fails_closed(sup, tmp_path, monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    out = tmp_path / "calls"
    paseo = bin_ / "paseo"
    paseo.write_text(f'#!/bin/sh\necho "$@" >> {out}\n[ -z "$FAIL" ]\n')
    paseo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    assert sup.paseo_prepare()
    calls = out.read_text().splitlines()
    assert any("daemon.tools.enabled false" in c for c in calls) and any("pluginsEnabled false" in c for c in calls)
    assert all(f"--home {sup.PASEO_HOME}" in c for c in calls)
    monkeypatch.setenv("FAIL", "1")
    assert not sup.paseo_prepare()  # a setting that did not apply: the daemon does not start
