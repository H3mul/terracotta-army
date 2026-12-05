import pathlib
import subprocess

BIN = pathlib.Path(__file__).parents[1] / "bin" / "claude"


def run(tmp_path, token=None):
    fake = tmp_path / "claude-real"
    fake.write_text('#!/bin/sh\necho "token=${CLAUDE_CODE_OAUTH_TOKEN-unset} args=$*"\n')
    fake.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "WS_CLAUDE_BIN": str(fake), "WS_LLM_FILE": str(tmp_path / "tok")}
    if token is not None:
        (tmp_path / "tok").write_text(token)
    return subprocess.run([str(BIN), "--version"], capture_output=True, text=True, env=env, check=False).stdout


def test_the_credential_reaches_claude_only_through_the_launcher(tmp_path):
    assert run(tmp_path, "sk-test-token\n") == "token=sk-test-token args=--version\n"


def test_without_a_credential_file_claude_still_starts(tmp_path):
    assert run(tmp_path) == "token=unset args=--version\n"
