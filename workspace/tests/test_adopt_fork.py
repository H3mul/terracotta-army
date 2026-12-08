import http.server
import json
import pathlib
import subprocess
import sys
import threading

import pytest

WS = pathlib.Path(__file__).parents[1] / "bin" / "ws"
ASKED: list[str] = []
ANSWER = {"eligible": True, "reason": "ok"}


class Fake(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ASKED.append(self.path)
        data = json.dumps(ANSWER).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@pytest.fixture
def rig(tmp_path):
    srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "token").write_text("tok\n")
    (tmp_path / "contract").write_text("1\n")
    env = {"TG_BROKER": f"http://127.0.0.1:{srv.server_port}", "TG_TOKEN_FILE": str(tmp_path / "token"),
           "TG_CONTRACT_FILE": str(tmp_path / "contract"), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    repo = tmp_path / "clone"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/up/app.git"], check=True)
    ASKED.clear()
    ANSWER.update(eligible=True, reason="ok")
    yield repo, env
    srv.shutdown()


def run(repo, env, fork):
    return subprocess.run([sys.executable, str(WS), "remote", "adopt-fork", fork], cwd=repo, env=env, capture_output=True, text=True, check=False)


def remotes(repo):
    out = subprocess.run(["git", "-C", str(repo), "remote", "-v"], capture_output=True, text=True, check=True).stdout
    return {line.split()[0]: line.split()[1] for line in out.splitlines()}


def test_an_eligible_fork_becomes_origin_and_the_original_upstream(rig):
    repo, env = rig
    assert run(repo, env, "me/app").returncode == 0
    assert remotes(repo) == {"origin": "https://github.com/me/app.git", "upstream": "https://github.com/up/app.git"}
    assert ASKED == ["/v1/push-eligible?repo=me/app"]
    assert run(repo, env, "me/app").returncode == 0  # idempotent
    assert remotes(repo)["upstream"] == "https://github.com/up/app.git"


def test_a_fork_that_is_not_repo_onboarded_is_refused_with_the_flow(rig):
    repo, env = rig
    ANSWER.update(eligible=False, reason="not_listed")
    r = run(repo, env, "me/app")
    assert r.returncode == 1 and "repo-onboard the fork" in r.stderr and "not_listed" in r.stderr
    assert remotes(repo) == {"origin": "https://github.com/up/app.git"}  # nothing changed


def test_no_credential_is_stored_in_the_config(rig):
    repo, env = rig
    run(repo, env, "me/app")
    cfg = (repo / ".git" / "config").read_text()
    assert "tok" not in cfg and "@github" not in cfg


@pytest.mark.parametrize("bad", ["nope", "a/b/c", "../x", "a/.."])
def test_only_owner_slash_repo_is_accepted(rig, bad):
    repo, env = rig
    assert run(repo, env, bad).returncode != 0 and ASKED == []
