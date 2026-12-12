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
        self._send(*(ANSWER["status"] if self.path.startswith("/v1/pr-status") else ANSWER["eligible"]))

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
    env = {"TG_BROKER": url, "TG_GIT_GATE": url, "TG_TOKEN_FILE": str(tmp_path / "token"),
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


def load_ws(env, monkeypatch):
    import importlib.machinery
    import importlib.util
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_loader("ws_mod", importlib.machinery.SourceFileLoader("ws_mod", str(WS)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.LAST_PR[:] = ["octo/spec", 7]
    return mod


@pytest.mark.parametrize("answer,rc,text", [
    ((200, {"state": "merged", "rule": ""}), 0, "pull request merged"),
    ((200, {"state": "needs-human", "rule": "path-outside"}), 1, "needs-human (path-outside)"),
    ((200, {"state": "failed", "rule": "HTTP 409"}), 1, "failed (HTTP 409)"),
    ((200, {"state": "closed", "rule": ""}), 1, "closed"),
    ((200, {"state": "pending", "rule": ""}), 3, "still pending"),
    ((403, {"hint": "no status"}), 4, ""),
])
def test_pr_wait_reports_the_outcome_in_its_exit_code(rig, monkeypatch, capsys, answer, rc, text):
    _, env, _ = rig
    ANSWER["status"] = answer
    mod = load_ws(env, monkeypatch)
    assert mod.wait_pr(0) == rc and text in capsys.readouterr().out
    assert any(s[1] == "/v1/pr-status?repo=octo/spec&number=7" for s in SEEN)


def test_pr_wait_without_a_pr_does_nothing(rig, monkeypatch):
    _, env, _ = rig
    mod = load_ws(env, monkeypatch)
    mod.LAST_PR.clear()
    assert mod.wait_pr(0) == 4


def test_gate_pr_announces_the_pr_to_the_broker_and_remembers_it(rig, monkeypatch, capsys):
    _, env, _ = rig
    mod = load_ws(env, monkeypatch)
    mod.LAST_PR.clear()
    assert mod.gate_pr("octo/spec", "ta/x", "t", None, "main") == 0
    assert mod.LAST_PR == ["octo/spec", 7, "", "ta/x"]  # repo, number, checkout, branch (the checkout is empty when none is given)
    assert ("POST", "/v1/notify", {"kind": "pr", "repo": "octo/spec", "number": 7}) == SEEN[-1][:3]


def test_pr_wait_with_an_unreachable_broker_gives_exit_4(rig, monkeypatch):
    _, env, _ = rig
    mod = load_ws({**env, "TG_BROKER": "http://127.0.0.1:1"}, monkeypatch)
    assert mod.wait_pr(0) == 4
