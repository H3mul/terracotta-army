import json
import sys
import time

from test_ws_keys import load


def fake_proc(tmp_path, pid, cmdline):
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(cmdline.replace(" ", "\0").encode())


def test_stale_state_removed_live_daemon_and_reused_pid_handled(tmp_path):
    m = load()
    home, proc = tmp_path / "home", tmp_path / "proc"
    proc.mkdir()
    srv = home / ".happier/servers/s"
    srv.mkdir(parents=True)
    (srv / "daemon.state.json").write_text(json.dumps({"pid": 111}))  # dead
    (srv / "daemon.state.json.lock").write_text("111")
    (home / ".paseo").mkdir()
    (home / ".paseo/paseo.pid").write_text(json.dumps({"pid": 222}))  # alive, but not paseo: a reused pid
    fake_proc(tmp_path, 222, "sleep 1")
    removed = m.clear_stale_daemon_state(home, proc)
    assert len(removed) == 3 and not list(srv.iterdir()) and not (home / ".paseo/paseo.pid").exists()


def test_live_daemon_state_is_left_alone(tmp_path):
    m = load()
    home = tmp_path / "home"
    (home / ".paseo").mkdir(parents=True)
    (home / ".paseo/paseo.pid").write_text('{"pid": 333}')
    fake_proc(tmp_path, 333, "node /usr/bin/paseo daemon run")
    assert m.clear_stale_daemon_state(home, tmp_path / "proc") == [] and (home / ".paseo/paseo.pid").exists()


def test_service_that_exits_immediately_reports_why(monkeypatch):
    m = load()
    s = m.Service("flaky", [sys.executable, "-c", "print('boom: no config'); raise SystemExit(1)"], required=False)
    now = time.time()
    for i in range(m.CRASH_REPORT):
        s.tick(now + i * 10)  # start
        s.proc.wait()
        time.sleep(0.2)  # let the pump thread read the output
        s.tick(now + i * 10 + 1)  # notice the exit
    c = s.crash_looping()
    assert c and "boom: no config" in c["tail"]


def test_alive_but_never_ready_daemon_is_restarted_and_reported(monkeypatch):
    m = load()
    s = m.Service("stuck", [sys.executable, "-c", "import time; time.sleep(60)"], required=False, probe=lambda: False)
    s.tick(1000.0)
    first = s.proc
    s.tick(1000.0 + m.READY_AFTER)  # probe runs in a thread
    first.wait(10)
    s.tick(1000.0 + m.READY_AFTER + 1)  # sees the exit
    assert first.poll() is not None and "never became ready; restarted" in s.tail
    s.stop()
