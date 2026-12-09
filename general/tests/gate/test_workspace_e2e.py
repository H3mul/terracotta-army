"""The real workspace tools (`ws pr`, the credential helper) against the real gate: no extra header, the pod token comes
from the helper, the push and the pull request both go through the gate."""

import os
import pathlib
import sys

import pytest

from .conftest import TOKEN, git

BIN = pathlib.Path(__file__).parents[3] / "workspace" / "bin"


@pytest.fixture
def pod(gate, tmp_path):
    ws = gate.ws
    git("config", "--unset", "http.extraheader", cwd=ws)
    base = gate.url.rsplit("/git/", 1)[0]
    host = base.removeprefix("http://")
    (tmp_path / "token").write_text(TOKEN + "\n")
    git("remote", "set-url", "origin", "https://github.com/octo/spec.git", cwd=ws)
    git("config", "remote.origin.pushurl", gate.url, cwd=ws)
    git("config", f"credential.{base}.helper", f"!{sys.executable} {BIN / 'git-credential-terracotta'}", cwd=ws)
    git("switch", "-q", "-c", "ta/e2e", cwd=ws)
    (tmp_path / "contract").write_text("1\n")
    env = {**os.environ, "TG_CONTRACT_FILE": str(tmp_path / "contract"), "TG_GIT_GATE": base, "TG_TOKEN_FILE": str(tmp_path / "token"), "TG_BROKER": "http://127.0.0.1:9",
           "HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    assert host
    return gate, env


def test_plain_git_push_authenticates_through_the_credential_helper(pod):
    gate, env = pod
    sha = gate.commit(gate.ws)
    import subprocess
    r = subprocess.run(["git", "push", "origin", "HEAD:refs/heads/ta/e2e"], cwd=gate.ws, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert gate.up_ref("refs/heads/ta/e2e") == sha


def test_ws_pr_pushes_and_opens_the_pull_request_through_the_gate(pod):
    gate, env = pod
    gate.commit(gate.ws)
    import subprocess
    r = subprocess.run([sys.executable, str(BIN / "ws"), "pr", "--title", "T", "--body", "B"], cwd=gate.ws, env=env,
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "https://github.com/octo/spec/pull/40" in r.stdout
    assert gate.app.pulls[0]["head"] == "ta/e2e" and gate.app.pulls[0]["base"] == "main"
    assert [e["event"] for e in gate.records()].count("gate-pr") == 1
