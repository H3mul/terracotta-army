import io
import os

import pytest
from factory import write_tree
from fake_github import new_keypair
from starlette.testclient import TestClient

from terracotta_general.gate.daemon import DirPolicy, GateSettings, build

APPS: dict = {}


def test_settings_need_the_pusher_key_and_nothing_of_the_reader():
    with pytest.raises(SystemExit, match="TG_GITHUB_APP_PUSHER_KEY_PATH"):
        GateSettings.from_env({"TG_POLICY_PATH": "p", "TG_SANDBOX_IDENTITY": "s"})
    s = GateSettings.from_env({"TG_POLICY_PATH": "p", "TG_SANDBOX_IDENTITY": "s", "TG_GITHUB_APP_PUSHER_KEY_PATH": "k",
                               "TG_GATE_CACHE_MAX": "1000"})
    assert (s.cache_max, s.listen_port) == (1000, 8081)


def test_policy_reloads_and_a_broken_tree_keeps_the_last_good_one(tmp_path):
    write_tree(tmp_path, APPS, **{"octo/spec": {}})
    errors = []
    pol = DirPolicy(str(tmp_path), errors.append)
    assert pol().gate_eligible("octo/spec").allowed
    (tmp_path / "repos" / "bad.yaml").write_text("schema: 1\nkind: GitRepo\nmetadata: {name: bad}\nrepo: github.com/octo/*\n")  # a glob: the loader refuses it
    os.utime(tmp_path / "repos" / "bad.yaml", (1, 99999))
    assert pol().gate_eligible("octo/spec").allowed and errors and "repo-remote" in errors[0]
    (tmp_path / "repos" / "bad.yaml").unlink()
    (tmp_path / "repos" / "octo-spec.yaml").unlink()
    write_tree(tmp_path, APPS, **{"octo/other": {}})
    assert pol().gate_eligible("octo/other").allowed and not pol().gate_eligible("octo/spec").allowed


def test_the_first_policy_must_load(tmp_path):
    (tmp_path / "repos").mkdir()
    (tmp_path / "repos" / "x.yaml").write_text("schema: 1\nkind: GitBroker\nmetadata: {name: x}\n")  # a broker document in repos/
    with pytest.raises(ValueError, match="kind-directory"):
        DirPolicy(str(tmp_path))


def test_build_wires_the_service_and_refuses_unauthenticated_callers(tmp_path):
    priv, _ = new_keypair()
    write_tree(tmp_path / "p", APPS, **{"octo/spec": {}})
    (tmp_path / "k.pem").write_text(priv)
    s = GateSettings.from_env({"TG_POLICY_PATH": str(tmp_path / "p"), "TG_SANDBOX_IDENTITY": "ws",
                               "TG_GITHUB_APP_PUSHER_KEY_PATH": str(tmp_path / "k.pem"), "TG_GITHUB_APP_PUSHER_CLIENT_ID": "Iv-gate", "TG_GATE_CACHE_DIR": str(tmp_path / "c")})

    class Deny:
        async def identify(self, t):
            return None
    asgi, _audit, _, _src = build(s, auth=Deny(), sinks=[io.StringIO()])
    c = TestClient(asgi)
    assert c.get("/git/octo/spec/info/refs?service=git-receive-pack").status_code == 401
    assert c.post("/v1/pr", json={}).status_code == 401
    assert c.get("/git/octo/spec/info/refs?service=git-upload-pack").status_code == 404   # no read surface
    assert (tmp_path / "c" / "hooks" / "pre-receive").exists()


def test_a_missing_pusher_client_id_stops_the_start(tmp_path):
    priv, _ = new_keypair()
    write_tree(tmp_path / "p", {}, **{"octo/spec": {}})
    (tmp_path / "k.pem").write_text(priv)
    s = GateSettings.from_env({"TG_POLICY_PATH": str(tmp_path / "p"), "TG_SANDBOX_IDENTITY": "ws",
                               "TG_GITHUB_APP_PUSHER_KEY_PATH": str(tmp_path / "k.pem")})
    with pytest.raises(SystemExit, match="TG_GITHUB_APP_PUSHER_CLIENT_ID"):
        build(s, sinks=[io.StringIO()])
