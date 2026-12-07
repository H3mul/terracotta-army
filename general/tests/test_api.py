import io
import json

import pytest
from starlette.testclient import TestClient

from terracotta_general import CONTRACT_VERSION
from terracotta_general.api import admin_app, sandbox_app
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.config import Settings
from terracotta_general.policy import Policy
from terracotta_general.requests import RequestStore

SANDBOX = "system:serviceaccount:ws:sandbox"


class FakeAuth:
    async def identify(self, token):
        return {"good": SANDBOX, "other": "system:serviceaccount:x:y"}.get(token)


@pytest.fixture
def parts():
    buf = io.StringIO()
    b = Broker(lambda: Policy(), RequestStore(), AuditLog(buf), FakeAuth(), SANDBOX)
    return b, buf


def hdr(token="good", ver=str(CONTRACT_VERSION)):
    h = {"X-Contract-Version": ver}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


@pytest.mark.parametrize("headers,code", [
    (hdr(), 400),                       # authenticated, but no JSON body
    (hdr(ver="abc"), 400),
    (hdr(ver="0"), 426),
    (hdr(token=None), 401),
    (hdr(token="bogus"), 401),
    (hdr(token="other"), 403),
])
def test_sandbox_credential_gating(parts, headers, code):
    b, buf = parts
    r = TestClient(sandbox_app(b)).post("/v1/credential", json={}, headers=headers)
    assert r.status_code == code
    assert json.loads(buf.getvalue().splitlines()[-1])["event"] == "refused"


def test_status_requires_auth_and_healthz_does_not(parts):
    b, _ = parts
    c = TestClient(sandbox_app(b))
    assert c.get("/healthz").status_code == 200
    assert c.get("/v1/status").status_code == 400
    assert c.get("/v1/status", headers=hdr()).json() == {"contract": CONTRACT_VERSION}


def test_admin_status(parts):
    b, _ = parts
    r = b.store.create("o/r", "read", 60)
    b.store.approve(r.id)
    out = TestClient(admin_app(b)).get("/admin/status").json()
    assert out["grants"][0]["repo"] == "o/r"


def test_settings_require_policy_and_identity():
    with pytest.raises(SystemExit):
        Settings.from_env({})
    s = Settings.from_env({"TG_POLICY_PATH": "/p", "TG_SANDBOX_IDENTITY": SANDBOX, "TG_LISTEN_PORT": "9",
                           "TG_GITHUB_APP_READER_CLIENT_ID": "Iv", "TG_GITHUB_APP_READER_KEY_PATH": "/k"})
    assert s.listen_port == 9 and s.audience == "terracotta-general"


def test_the_admin_app_settings_are_gone():
    base = {"TG_GITHUB_APP_READER_CLIENT_ID": "r", "TG_GITHUB_APP_READER_KEY_PATH": "/k", "TG_POLICY_PATH": "/p",
            "TG_SANDBOX_IDENTITY": SANDBOX, "TG_GITHUB_APP_ADMIN_CLIENT_ID": "a", "TG_GITHUB_APP_ADMIN_SECRET_PATH": "/as",
            "TG_GITHUB_APP_WRITER_CLIENT_ID": "w", "TG_ONBOARD_DEVICE_FLOW": "1", "TG_GITHUB_APP_PUSHER_CLIENT_ID": "p",
            "TG_GITHUB_APP_PUSHER_KEY_PATH": "/pk"}
    s = Settings.from_env(base)  # old env vars are ignored, not an error: the cluster can drop them after the release (D22)
    assert not hasattr(s, "writer_client_id") and (s.pusher_client_id, s.pusher_key_path) == ("p", "/pk")



def test_the_policys_app_id_wins_over_the_deployments_and_tracks_reloads(tmp_path):
    from terracotta_general.github import App
    ids = ["Iv.policy"]
    app = App(lambda: ids[0] or "Iv.env", "k", None)
    assert app.client_id == "Iv.policy"
    ids[0] = ""
    assert app.client_id == "Iv.env"
