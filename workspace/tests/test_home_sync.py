import os
import subprocess

import pytest
from test_ws_keys import load


def git(cwd, *a):
    return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """A dotfiles repo with two commits and a fake chezmoi that records what it saw."""
    r = tmp_path / "remote"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "f").write_text("one")
    git(r, "add", "f")
    git(r, "commit", "-qm", "one")
    first = git(r, "rev-parse", "HEAD")
    (r / "f").write_text("two")
    git(r, "commit", "-qam", "two")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    out = tmp_path / "chezmoi.out"
    (bin_ / "chezmoi").write_text(f'#!/bin/sh\necho "$TA_WORKSPACE $@ $(cat "$3/f")" > {out}\n')
    (bin_ / "chezmoi").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.delenv("TA_WORKSPACE", raising=False)
    return r, first, out


def test_applies_the_pinned_commit_not_the_branch_tip(remote, tmp_path):
    r, first, out = remote
    load().home_sync(first, str(r), tmp_path / "src")
    assert out.read_text().split()[0] == "1"  # workspace mode is forced
    assert out.read_text().split()[-1] == "one"  # and the source is the pinned commit, not main
    load().home_sync(first, str(r), tmp_path / "src")  # re-run on an existing checkout


def test_bad_ref_is_refused_before_anything_runs(remote, tmp_path):
    r, _, out = remote
    for bad in ("", "main", "abc123", "g" * 40):
        with pytest.raises(ValueError):
            load().home_sync(bad, str(r), tmp_path / "src")
    assert not out.exists() and not (tmp_path / "src").exists()


def test_unknown_commit_raises(remote, tmp_path):
    r, _, _ = remote
    with pytest.raises(subprocess.CalledProcessError):
        load().home_sync("0" * 40, str(r), tmp_path / "src")


def test_mem_sync_runs_import_then_export_and_stamps(tmp_path, monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    out = tmp_path / "calls"
    (bin_ / "mem-sync").write_text(f'#!/bin/sh\necho "$@" >> {out}\n')
    (bin_ / "mem-sync").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    m = load()
    monkeypatch.setattr(m, "MEM_LOG", tmp_path / "logs/supervisor.log")
    monkeypatch.setattr(m, "MEM_STAMP", tmp_path / "last-run")
    m.mem_sync()
    assert out.read_text().split("\n")[:2] == ["import --all", "export --all"]
    assert (tmp_path / "last-run").read_text().isdigit()
    (bin_ / "mem-sync").write_text("#!/bin/sh\nexit 3\n")
    with pytest.raises(subprocess.CalledProcessError):
        m.mem_sync()


def test_mem_wait_catches_up_and_waits_for_home(tmp_path, monkeypatch):
    m = load()
    monkeypatch.setattr(m, "MEM_STAMP", tmp_path / "last-run")
    assert m.mem_wait() == 0  # never ran
    (tmp_path / "last-run").write_text(str(int(__import__("time").time()) - 600))
    assert 2900 < m.mem_wait() <= 3000  # ran 10 minutes ago
    (tmp_path / "last-run").write_text("0")
    assert m.mem_wait() == 0  # overdue


def test_mem_loop_waits_for_home_then_retries_in_ten_minutes(tmp_path, monkeypatch):
    m = load()
    monkeypatch.setattr(m, "MEM_STAMP", tmp_path / "last-run")
    sleeps, calls = [], []

    def sleep(n):
        sleeps.append(n)
        if n == 5:
            m.home_status["ok"] = True  # home sync finishes during the wait
        if len(sleeps) > 3:
            raise KeyboardInterrupt

    def fail():
        calls.append(1)
        raise subprocess.CalledProcessError(1, "mem-sync")

    monkeypatch.setattr(m.time, "sleep", sleep)
    monkeypatch.setattr(m, "mem_sync", fail)
    m.home_status.clear()
    with pytest.raises(KeyboardInterrupt):
        m.keep_mem_synced()
    assert sleeps[0] == 5 and calls  # waited for home, then ran at once
    assert sleeps[2] == m.HOME_RETRY  # and a failure retries in ten minutes, not an hour


def test_session_env_passes_extras_but_never_a_secret(tmp_path, monkeypatch):
    ws = load()
    for k, v in {"TG_GIT_GATE": "http://gate", "TA_GIT_NAME": "bot", "MY_FLAG": "1", "OPENAI_API_KEY": "sk-x", "BAD NAME": "x"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("WS_SESSION_ENV", "MY_FLAG, TA_GIT_NAME OPENAI_API_KEY BAD-NAME")
    tpl = tmp_path / "tpl"
    tpl.write_text("Port 2222\n")
    monkeypatch.setattr(ws, "SSHD_TEMPLATE", tpl)
    out = ws.render_sshd_config(tmp_path / "hostkey", tmp_path / "out").read_text()
    assert "TG_GIT_GATE=http://gate" in out and "TA_GIT_NAME=bot" in out and "MY_FLAG=1" in out
    assert "sk-x" not in out and "BAD" not in out
