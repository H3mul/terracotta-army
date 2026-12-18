"""ta-release-v0-2-6 group 12 (D5): the gate follows the broker for policy, reports its budget back, and the broker shows the remaining budget."""

import asyncio
import io
import time

import httpx
from fake_github import new_keypair
from starlette.testclient import TestClient
from test_policy_source import Fake, build, poll, repo_text

from terracotta_general import CONTRACT_VERSION
from terracotta_general.api import sandbox_app
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.gate.brokerpolicy import BrokerReleaseApi
from terracotta_general.gate.daemon import GateSettings, SourcePolicy
from terracotta_general.gate.daemon import build as build_gate
from terracotta_general.policy_tree.source import PolicySource

SANDBOX, GATE, CTL = "system:serviceaccount:ws:sandbox", "system:serviceaccount:tg:gate", "system:serviceaccount:tg:controller"
H = {"X-Contract-Version": str(CONTRACT_VERSION)}


class Auth:
    async def identify(self, token):
        return {"sandbox": SANDBOX, "gate": GATE, "ctl": CTL}.get(token)


def bearer(who):
    return {**H, "Authorization": f"Bearer {who}"}


def broker_with_release(tmp_path):
    api = Fake()
    api.add("20261208.1", build(tmp_path, "20261208.1"))
    src = PolicySource(api, tmp_path / "bstate", engine="1.0")
    poll(src)
    b = Broker(lambda: src.current, AuditLog(io.StringIO()), Auth(), SANDBOX, controller_identity=CTL, gate_identity=GATE, policy_source=src)
    return api, src, b


class Net(httpx.AsyncBaseTransport):
    """The gate's way to the broker, with an outage switch."""

    def __init__(self, b):
        self.inner, self.down = httpx.ASGITransport(app=sandbox_app(b)), False

    async def handle_async_request(self, request):
        if self.down:
            raise httpx.ConnectError("broker down")
        return await self.inner.handle_async_request(request)


def gate_source(tmp_path, net, name="gstate"):
    (tmp_path / "token").write_text("gate")
    api = BrokerReleaseApi("http://broker", str(tmp_path / "token"), httpx.AsyncClient(transport=net))
    return PolicySource(api, tmp_path / name, engine="1.0"), api


def test_the_service_routes_take_the_gate_identity_and_nobody_else(tmp_path):
    _, _, b = broker_with_release(tmp_path)
    c = TestClient(sandbox_app(b))
    assert c.get("/s/v1/policy", headers=bearer("gate")).status_code == 200
    for who in ("sandbox", "ctl"):
        assert c.get("/s/v1/policy", headers=bearer(who)).status_code == 403
        assert c.post("/s/v1/report", headers=bearer(who), json={}).status_code == 403
    for path in ("/v1/repo-policy?repo=o/a", "/v1/pr-status?repo=o/a&number=1", "/c/v1/pending", "/v1/workspace-tools"):
        assert c.get(path, headers=bearer("gate")).status_code == 403   # the gate role reaches nothing else
    assert c.get("/s/v1/policy", headers={"X-Contract-Version": str(CONTRACT_VERSION)}).status_code == 401
    unconfigured = TestClient(sandbox_app(Broker(b.policy, b.audit, Auth(), SANDBOX)))
    assert unconfigured.get("/s/v1/policy", headers=bearer("gate")).status_code == 403   # no TG_GATE_IDENTITY: nobody


def test_the_bundle_is_the_applied_release_and_an_unchanged_version_answers_304(tmp_path):
    _, src, b = broker_with_release(tmp_path)
    c = TestClient(sandbox_app(b))
    r = c.get("/s/v1/policy", headers=bearer("gate"))
    assert r.json()["version"] == "20261208.1" and r.headers["etag"] == '"20261208.1"'
    assert c.get("/s/v1/policy", headers={**bearer("gate"), "If-None-Match": r.headers["etag"]}).status_code == 304
    assert TestClient(sandbox_app(Broker(lambda: src.current, b.audit, Auth(), SANDBOX, gate_identity=GATE))).get(
        "/s/v1/policy", headers=bearer("gate")).status_code == 503   # a broker that follows no release has nothing to serve


def test_the_gate_follows_a_policy_change_within_one_poll_and_a_warm_gate_survives_an_outage(tmp_path):
    api, src, b = broker_with_release(tmp_path)
    net = Net(b)
    g, _ = gate_source(tmp_path, net)
    assert asyncio.run(g.poll_once()).version == "20261208.1" and g.current.member("o/a")
    assert asyncio.run(g.poll_once()) is None                                    # unchanged: 304
    api.add("20261208.2", build(tmp_path, "20261208.2", {"b.yaml": repo_text("o/b")}))
    poll(src)                                                                     # the broker applies the next release
    assert asyncio.run(g.poll_once()).version == "20261208.2" and g.current.member("o/b")
    net.down = True
    assert asyncio.run(g.poll_once()) is None and g.current.member("o/b")        # broker down: the last good keeps serving
    restarted, _ = gate_source(tmp_path, net)                                     # a restart with the broker still down
    assert SourcePolicy(restarted)().member("o/b")                                # comes back on the volume's last good


def test_a_cold_gate_with_no_broker_refuses_everything_and_says_why(tmp_path):
    _, _, b = broker_with_release(tmp_path)
    net = Net(b)
    net.down = True
    cold, _ = gate_source(tmp_path, net, "cold")
    asyncio.run(cold.poll_once())
    pol = SourcePolicy(cold)
    assert pol.unavailable and not pol().gate_eligible("o/a").allowed
    priv, _ = new_keypair()
    (tmp_path / "k.pem").write_text(priv)
    s = GateSettings.from_env({"TG_BROKER": "http://broker", "TG_BROKER_TOKEN_PATH": str(tmp_path / "token"), "TG_SANDBOX_IDENTITY": "ws",
                               "TG_GITHUB_APP_PUSHER_KEY_PATH": str(tmp_path / "k.pem"), "TG_GITHUB_APP_PUSHER_CLIENT_ID": "Iv", "TG_GATE_CACHE_DIR": str(tmp_path / "c"),
                               "TG_GATE_POLICY_STATE": str(tmp_path / "gs")})

    class WS:
        async def identify(self, t):
            return "ws"
    down = httpx.AsyncClient(transport=net)
    asgi, _audit, _, _src = build_gate(s, auth=WS(), http=down, sinks=[io.StringIO()])
    r = TestClient(asgi).get("/git/o/a/info/refs?service=git-receive-pack", headers={"Authorization": "Bearer t"})
    assert "policy unavailable" in r.text


def test_the_gate_reports_its_budget_and_repo_policy_shows_what_is_left(tmp_path):
    _, _, b = broker_with_release(tmp_path)
    c = TestClient(sandbox_app(b))
    ask = lambda: c.get("/v1/repo-policy", params={"repo": "o/a"}, headers=bearer("sandbox")).json()["budget"]
    assert ask() == "unknown"                                                      # no report yet
    now = time.time()
    r = c.post("/s/v1/report", headers=bearer("gate"), json={"at": now, "repos": {"o/a": 7, "o/zzz": 1}, "oldest": {"o/a": now - 3600}})
    assert r.status_code == 200
    got = ask()
    limit = b.policy().per_repo_per_day("o/a")
    assert (got["counted"], got["limit"], got["remaining"]) == (7, limit, limit - 7) and 82700 < got["resets_in"] <= 82800
    b.budget["received"] = time.time() - 301                                       # a stale report is not a number
    assert ask() == "unknown"
    for bad in ({}, {"at": "x", "repos": {}, "oldest": {}}, {"at": 1, "repos": [], "oldest": {}}, {"at": True, "repos": {}, "oldest": {}}):
        assert c.post("/s/v1/report", headers=bearer("gate"), json=bad).status_code == 400

