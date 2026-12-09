import io

import pytest
from fake_github import new_keypair
from starlette.testclient import TestClient

from terracotta_general.gate.daemon import FilePolicy, GateSettings, build

POLICY = "github_apps: {pusher: {client_id: Iv-gate}}\nwrite: {push: {gate: [octo/spec]}}\n"


def test_settings_need_the_pusher_key_and_nothing_of_the_reader():
    with pytest.raises(SystemExit, match="TG_GITHUB_APP_PUSHER_KEY_PATH"):
        GateSettings.from_env({"TG_POLICY_PATH": "p", "TG_SANDBOX_IDENTITY": "s"})
    s = GateSettings.from_env({"TG_POLICY_PATH": "p", "TG_SANDBOX_IDENTITY": "s", "TG_GITHUB_APP_PUSHER_KEY_PATH": "k",
                               "TG_GATE_CACHE_MAX": "1000"})
    assert (s.cache_max, s.listen_port) == (1000, 8081)


def test_policy_reloads_and_a_broken_file_keeps_the_last_good_one(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text(POLICY)
    errors = []
    pol = FilePolicy(str(f), errors.append)
    assert pol().gate_eligible("octo/spec").allowed
    f.write_text("write: {push: {gate: ['octo/*']}}")      # a glob: the loader refuses it
    import os
    os.utime(f, (1, 99999))
    assert pol().gate_eligible("octo/spec").allowed and errors and "gate-exact" in errors[0]
    f.write_text("write: {push: {gate: [octo/other]}}")
    os.utime(f, (1, 199999))
    assert pol().gate_eligible("octo/other").allowed and not pol().gate_eligible("octo/spec").allowed


def test_the_first_policy_must_load(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("write: {push: {gate: ['octo/*']}}")
    with pytest.raises(ValueError, match="gate-exact"):
        FilePolicy(str(f))


def test_build_wires_the_service_and_refuses_unauthenticated_callers(tmp_path):
    priv, _ = new_keypair()
    (tmp_path / "p.yaml").write_text(POLICY)
    (tmp_path / "k.pem").write_text(priv)
    s = GateSettings.from_env({"TG_POLICY_PATH": str(tmp_path / "p.yaml"), "TG_SANDBOX_IDENTITY": "ws",
                               "TG_GITHUB_APP_PUSHER_KEY_PATH": str(tmp_path / "k.pem"), "TG_GATE_CACHE_DIR": str(tmp_path / "c")})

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
    (tmp_path / "p.yaml").write_text("write: {push: {gate: [octo/spec]}}")
    (tmp_path / "k.pem").write_text(priv)
    s = GateSettings.from_env({"TG_POLICY_PATH": str(tmp_path / "p.yaml"), "TG_SANDBOX_IDENTITY": "ws",
                               "TG_GITHUB_APP_PUSHER_KEY_PATH": str(tmp_path / "k.pem")})
    with pytest.raises(SystemExit, match="client id"):
        build(s, sinks=[io.StringIO()])
