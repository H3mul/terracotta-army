import asyncio
import re

import pytest
from rig import H, make_rig
from starlette.testclient import TestClient

from terracotta_general.api import admin_app, sandbox_app

NOREAD = {"grants": {"read": {"enabled": False}}}


@pytest.fixture
def env(tmp_path):
    r = make_rig(tmp_path, **{"octo/mine": {}, "octo/secret": NOREAD})
    return r, TestClient(sandbox_app(r.broker)), TestClient(admin_app(r.broker))


def cred(client, path, username="", host="github.com"):
    return client.post("/v1/credential", headers=H, json={"host": host, "path": path, "username": username})


def test_a_member_gets_a_token_and_audit_has_no_secret(env):
    r, c, _ = env
    resp = cred(c, "octo/mine.git")
    assert resp.status_code == 200 and resp.json()["username"] == "x-access-token"
    assert resp.json()["password"].startswith("ghs_") and resp.json()["password"] not in r.buf.getvalue()
    assert r.fake.tokens[resp.json()["password"]]["perms"] == {"contents": "read", "metadata": "read"}


def test_the_token_is_cached_for_the_policy_ttl_and_minted_again_after_it(tmp_path):
    from terracotta_general.reads import ReadTokens
    r = make_rig(tmp_path, {"grants": {"read": {"ttl": "10m"}}}, **{"octo/mine": {}})
    now = [1000.0]
    reads = ReadTokens(r.broker.app, r.life.policy, r.broker.audit, r.broker.reads._ledger, clock=lambda: now[0])
    first = asyncio.run(reads.token_for("octo/mine"))
    assert first.expires_at == 1600.0  # the caller sees the ttl, not GitHub's longer token life
    now[0] += 300
    assert asyncio.run(reads.token_for("octo/mine")).value == first.value  # cached: one mint
    assert len(r.fake.tokens) == 1
    now[0] += 400
    second = asyncio.run(reads.token_for("octo/mine"))
    assert second.value != first.value and r.fake.tokens[first.value]["revoked"]


def test_a_non_member_and_a_member_with_read_off_get_no_credential(env):
    r, c, _ = env
    for repo, why in (("octo/other", "membership is explicit"), ("octo/secret", "switches `read` off"), ("stranger/x", "membership is explicit")):
        resp = cred(c, repo)
        assert resp.status_code == 403 and "not readable" in resp.json()["hint"] and why in resp.json()["hint"]
    assert not r.fake.tokens  # nothing was minted for any of them


def test_ci_read_adds_the_check_permissions_to_the_read_token(tmp_path):
    r = make_rig(tmp_path, **{"octo/mine": {"grants": {"push": {"ci_read": True}}}, "octo/other": {}})
    c = TestClient(sandbox_app(r.broker))
    assert r.fake.tokens[cred(c, "octo/mine").json()["password"]]["perms"] == {"contents": "read", "metadata": "read", "checks": "read", "actions": "read", "statuses": "read"}
    assert r.fake.tokens[cred(c, "octo/other").json()["password"]]["perms"] == {"contents": "read", "metadata": "read"}


def test_a_write_credential_is_never_served_here(env):
    _, c, _ = env
    for repo in ("octo/mine", "octo/other"):
        resp = cred(c, repo, username="writer")
        assert resp.status_code == 403 and "git gate" in resp.json()["hint"]
        assert not re.search(r"credential|agent forward|ssh-agent", resp.json()["hint"].replace("no write credential", ""), re.IGNORECASE)  # A5: never advise forwarding


def test_revoke_kills_the_token(env):
    r, c, admin = env
    resp = cred(c, "octo/mine")
    assert admin.post("/admin/revoke", json={"repo": "octo/mine"}).json() == {"revoked": 1}
    assert r.fake.tokens[resp.json()["password"]]["revoked"]
    assert cred(c, "octo/mine").status_code == 200  # still a member: the next request mints a fresh one


def test_bad_inputs(env):
    _, c, _ = env
    assert cred(c, "not-a-repo").status_code == 400
    assert cred(c, "octo/mine", host="gitlab.com").status_code == 403
    assert c.post("/v1/credential", headers=H, json={"host": 1, "path": "x"}).status_code == 400


def test_check_and_status(env):
    _, c, admin = env
    cred(c, "octo/mine")
    out = admin.get("/admin/check", params={"repo": "octo/mine"}).json()
    assert out["member"] and out["read_token_held"] is True and out["allowed"] == {"read": True, "push": True}
    assert admin.get("/admin/check", params={"repo": "octo/other"}).json()["member"] is False
    assert admin.get("/admin/status").json()["reads"] == ["octo/mine"]
