"""The sandbox's push starts a write approval; a human's GitHub login finishes it (ta-v1-workflow 1)."""

import asyncio

import pytest
from fake_github import FakeGitHub  # noqa: F401 - the Rig builds it
from starlette.testclient import TestClient
from test_writes import POLICY, Rig

from terracotta_general.api import sandbox_app
from terracotta_general.broker import Broker
from terracotta_general.credential import serve_credential

H = {"X-Contract-Version": "1", "Authorization": "Bearer sb"}


class Auth:
    async def identify(self, t):
        return {"sb": "sb", "ctl": "ctl"}.get(t)


def broker(r, **kw):
    return Broker(lambda: POLICY, r.store, r.audit, Auth(), "sb", grants=r.grants, writes=r.w,
                  controller_identity="ctl", **kw)


async def ask(b, repo="octo/a.git", rid=""):
    return await serve_credential(b, "github.com", repo, "writer", "sb", rid)


def run(c):
    return asyncio.run(c)


def test_push_starts_one_approval_and_the_login_finishes_it(tmp_path):
    async def go():
        r = Rig(tmp_path)
        b = broker(r)
        code, body = await ask(b)
        assert code == 202 and body["state"] == "pending" and len(r.fake.devices) == 1
        rid = body["request"]
        assert await ask(b, rid=rid) == (202, {"state": "pending", "request": rid, "retry_after": 3})
        assert len(r.fake.devices) == 1  # joining, not starting another
        await r.settle()
        code, body = await ask(b, rid=rid)
        assert code == 200 and body["password"] in r.live()
        assert r.w.outcome(rid) == "approved"

    run(go())


def test_a_refused_approval_is_not_silently_restarted(tmp_path):
    async def go():
        r = Rig(tmp_path, outcome="denied")
        b = broker(r)
        _, body = await ask(b)
        await r.settle()
        code, out = await ask(b, rid=body["request"])
        assert code == 403 and "device-denied" in out["hint"] and len(r.fake.devices) == 1
        code, _ = await ask(b)  # a fresh push, no request named: asks again
        assert code == 202 and len(r.fake.devices) == 2

    run(go())


def test_policy_forbidden_repo_never_starts_a_flow(tmp_path):
    async def go():
        r = Rig(tmp_path)
        b = broker(r)
        for repo in ("octo/b.git", "octo/c.git", "stranger/x.git"):
            code, out = await ask(b, repo)
            assert code == 403 and "write refused" in out["hint"]
        assert not r.fake.devices

    run(go())


def test_someone_elses_login_cannot_finish_the_code(tmp_path):
    async def go():
        r = Rig(tmp_path)
        r.fake.approver = "mallory"
        r.w._approvers = frozenset({"octo"})
        b = broker(r)
        _, body = await ask(b)
        await r.settle()
        code, out = await ask(b, rid=body["request"])
        assert code == 403 and "approver-not-operator" in out["hint"]
        assert not r.live() and not r.users_live()  # nothing minted, parent revoked

    run(go())


def test_the_operator_login_passes_the_check(tmp_path):
    async def go():
        r = Rig(tmp_path)
        r.w._approvers = frozenset({"octo"})
        b = broker(r)
        _, body = await ask(b)
        await r.settle()
        assert (await ask(b, rid=body["request"]))[0] == 200

    run(go())


def test_pending_feed_is_controller_only_and_carries_no_secret(tmp_path):
    async def go():
        r = Rig(tmp_path, outcome=None)
        b = broker(r)
        await ask(b)
        return r, b

    _, b = run(go())
    c = TestClient(sandbox_app(b))
    assert c.get("/c/v1/pending", headers=H).status_code == 403  # the sandbox itself
    out = c.get("/c/v1/pending", headers={**H, "Authorization": "Bearer ctl"}).json()
    [card] = out["pending"]
    assert card["repo"] == "octo/a" and card["user_code"] == "ABCD-1234"
    assert card["verification_uri"] == "https://github.com/login/device" and card["ttl"] == 1800
    flat = repr(out)
    assert "dev-" not in flat and "ghu_" not in flat  # no device code, no token


def test_a_repo_the_writer_app_is_not_installed_on_gets_no_token(tmp_path):
    async def go():
        r = Rig(tmp_path)
        r.fake.writer_inst = set()  # the reader App is on octo, the writer App is not
        b = broker(r)
        _, body = await ask(b)
        await r.settle()
        code, out = await ask(b, rid=body["request"])
        assert code == 403 and "writer-not-installed" in out["hint"]
        assert not r.live() and not r.users_live()  # nothing minted, the parent token revoked

    run(go())


def test_the_writer_check_says_nothing_when_github_does_not_answer(tmp_path):
    async def go():
        r = Rig(tmp_path)
        assert await r.writer.installed_on("not-a-token", "octo", "a") is None  # 401: GitHub's exchange decides

    run(go())


def test_a_critical_repo_is_refused_unless_its_default_branch_is_protected(tmp_path):
    async def go():
        r = Rig(tmp_path)
        verdict = {"v": False}

        async def guard(repo):
            return None if verdict["v"] else "critical repo: its default branch must be protected"

        r.w._guard = guard
        with pytest.raises(PermissionError, match="protected"):
            await r.w.begin("octo/a", None, "operator")
        assert not r.fake.devices
        verdict["v"] = True
        await r.w.begin("octo/a", None, "operator")
        assert len(r.fake.devices) == 1

    run(go())
