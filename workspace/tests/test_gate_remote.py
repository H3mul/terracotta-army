"""ws and the credential helper with the git gate (ta-git-gate 4.1-4.3)."""

import http.server
import json
import pathlib
import subprocess
import sys
import threading

import pytest

BIN = pathlib.Path(__file__).parents[1] / "bin"
WS, HELPER = BIN / "ws", BIN / "git-credential-terracotta"
ANSWER: dict = {}
SEEN: list = []


class Fake(http.server.BaseHTTPRequestHandler):
    def _send(self, code, out):
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        SEEN.append(("GET", self.path, None))
        self._send(*ANSWER["eligible"])

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        SEEN.append(("POST", self.path, body, self.headers["authorization"]))
        self._send(*ANSWER["pr"])

    def log_message(self, *_):
        pass


@pytest.fixture
def rig(tmp_path):
    srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "token").write_text("sa-token\n")
    (tmp_path / "contract").write_text("1\n")
    url = f"http://127.0.0.1:{srv.server_port}"
    env = {"TG_BROKER": url, "TG_GATE": url, "TG_TOKEN_FILE": str(tmp_path / "token"),
           "TG_CONTRACT_FILE": str(tmp_path / "contract"), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    repo = tmp_path / "clone"
    subprocess.run(["git", "init", "-q", "-b", "ta/x", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/octo/spec.git"], check=True)
    SEEN.clear()
    ANSWER.update(eligible=(200, {"eligible": True, "reason": "ok", "kind": "gate"}), pr=(200, {"number": 7, "url": "https://github.com/octo/spec/pull/7"}))
    yield repo, env, url
    srv.shutdown()


def ws(repo, env, *args):
    return subprocess.run([sys.executable, str(WS), *args], cwd=repo, env=env, capture_output=True, text=True, check=False)


def cfg(repo, key):
    return subprocess.run(["git", "-C", str(repo), "config", "--get", key], capture_output=True, text=True, check=False).stdout.strip()


def test_refresh_points_pushes_of_a_gate_repo_at_the_gate_and_fetches_stay(rig):
    repo, env, url = rig
    r = ws(repo, env, "remote", "refresh")
    assert r.returncode == 0 and "git gate" in r.stdout
    assert cfg(repo, "remote.origin.pushurl") == f"{url}/git/octo/spec"
    assert cfg(repo, "remote.origin.url") == "https://github.com/octo/spec.git"
    assert SEEN[0][1] == "/v1/push-eligible?repo=octo/spec"


def test_refresh_removes_the_gate_pushurl_when_the_repo_leaves_the_gate_list(rig):
    repo, env, _ = rig
    ws(repo, env, "remote", "refresh")
    ANSWER["eligible"] = (200, {"eligible": True, "reason": "ok"})
    assert ws(repo, env, "remote", "refresh").returncode == 0
    assert cfg(repo, "remote.origin.pushurl") == ""


def test_refresh_keeps_a_pushurl_that_is_not_ours(rig):
    repo, env, _ = rig
    subprocess.run(["git", "-C", str(repo), "config", "remote.origin.pushurl", "ssh://elsewhere/x"], check=True)
    ANSWER["eligible"] = (200, {"eligible": False, "reason": "not_listed"})
    ws(repo, env, "remote", "refresh")
    assert cfg(repo, "remote.origin.pushurl") == "ssh://elsewhere/x"


def test_refresh_when_the_broker_cannot_be_asked_changes_nothing(rig):
    repo, env, _ = rig
    ANSWER["eligible"] = (503, {})
    r = ws(repo, env, "remote", "refresh")
    assert r.returncode == 1 and cfg(repo, "remote.origin.pushurl") == ""


def test_credential_helper_gives_the_gate_the_pod_token_and_only_the_gate(rig):
    _, env, url = rig
    host = url.removeprefix("http://")
    r = subprocess.run([sys.executable, str(HELPER), "get"], input=f"protocol=http\nhost={host}\n\n", env=env,
                       capture_output=True, text=True, check=False)
    assert r.stdout.splitlines() == ["username=workspace", "password=sa-token"]
    other = subprocess.run([sys.executable, str(HELPER), "get"], input="protocol=https\nhost=example.com\n\n", env=env,
                           capture_output=True, text=True, check=False)
    assert other.stdout == ""
