import asyncio

"""The sandbox and controller routes that remain after the token route went (ta-policy-tree 10.4): notify, pr-status, push-eligible."""

import pytest
from rig import H, make_rig
from starlette.testclient import TestClient
from typer.testing import CliRunner

from terracotta_general import cli
from terracotta_general.api import admin_app, sandbox_app

runner = CliRunner()
NOPUSH = {"grants": {"push": {"enabled": False}}}


@pytest.fixture
def rig(monkeypatch, tmp_path):
    r = make_rig(tmp_path, pusher=True, installs={1: ("octo", ["mine", "a", "quiet"])},
                 **{"octo/a": {}, "octo/mine": NOPUSH, "octo/quiet": {"notify": {"events": []}}})
    with TestClient(admin_app(r.broker), base_url="http://broker") as admin, TestClient(sandbox_app(r.broker)) as sb:
        monkeypatch.setattr(cli, "admin_client", lambda: admin)
        yield r, sb


def notify(sb, **body):
    return sb.post("/v1/notify", headers=H, json={"kind": "pr", "repo": "octo/a", "number": 1, **body})


def pr(r, repo="octo/a", **kw):
    r.fake.pulls.append({"repo": repo, "head": "ta/x", "base": "main", "title": "t", **kw})


def test_pending_feed_is_for_the_controller_only(rig):
    _r, sb = rig
    assert sb.get("/c/v1/pending", headers=H).status_code == 403  # the sandbox is not the controller


def test_notify_posts_a_verified_pr_and_refuses_the_rest(rig):
    r, sb = rig
    assert notify(sb).status_code == 403  # no such PR yet
    pr(r)
    resp = notify(sb)
    assert resp.status_code == 200 and resp.json() == {"posted": True}
    assert not r.broker.notices.feed()  # held until CI has had its say
    asyncio.run(r.broker.notices.sweep())
    assert any(n["id"] == "pr-octo/a-1" for n in r.broker.notices.feed())
    assert notify(sb, repo="octo/mine").status_code == 403  # a member the gate does not serve
    assert notify(sb, repo="octo/zzz").status_code == 403  # not a member
    for bad in ({"kind": "x"}, {"repo": "nope"}, {"number": "1"}, {"number": True}, {"number": 0}):
        assert notify(sb, **bad).status_code == 400
    assert sb.post("/v1/notify", json={}).status_code in (400, 401)  # unauthenticated


def test_notify_refuses_a_branch_the_gate_would_not_have_pushed(rig):
    r, sb = rig
    pr(r, head="release/1")  # not in allowed_refs
    assert notify(sb).status_code == 403
    r.fake.pulls[0]["head"] = "main"  # the default branch is denied by the root default
    assert notify(sb).status_code == 403


def test_notify_is_silent_for_a_repo_with_empty_notify_on(rig):
    r, sb = rig
    pr(r, repo="octo/quiet")
    assert notify(sb, repo="octo/quiet").status_code == 200 and not r.broker.notices.feed()


def test_notify_is_off_during_a_stop(rig):
    r, sb = rig
    pr(r)
    r.broker.life.set_stopped(True)
    assert notify(sb).status_code == 403 and not r.broker.notices.feed()


def test_the_cli_onboard_check_and_list(rig):
    out = runner.invoke(cli.app, ["repo-onboard", "check", "octo/a", "octo/mine", "octo/zzz"]).output
    assert "octo/a: served by the gate" in out and "octo/mine: NOT served" in out and "add a GitRepo document" in out
    listed = runner.invoke(cli.app, ["repo-onboard", "list"]).output
    assert "octo/a" in listed and "member, served by the gate" in listed and "octo/mine" in listed
    assert runner.invoke(cli.app, ["repo-onboard", "template"]).exit_code == 2  # rulesets are gone


def test_onboarding_routes_are_not_on_the_sandbox(rig):
    _r, sb = rig
    assert sb.post("/admin/repo-onboard", headers=H, json={"repos": ["octo/a"]}).status_code == 404
    assert sb.post("/v1/onboard", headers=H, json={"repos": ["octo/a"]}).status_code == 404


def test_onboard_bad_inputs(rig):
    r, _ = rig
    with TestClient(admin_app(r.broker)) as admin:
        assert admin.post("/admin/repo-onboard", json={"repos": ["nope"]}).status_code == 400
        assert admin.post("/admin/repo-onboard", json={"repos": [f"octo/r{i}" for i in range(21)]}).status_code == 400
        assert admin.post("/admin/repo-onboard", json={"repos": []}).status_code == 400
        assert admin.get("/admin/repo-onboard/zzzz").status_code == 404


def test_push_eligible_is_a_read_only_route_with_fixed_word_reasons(rig):
    r, sb = rig
    r.broker.controller_identity = "ctrl"
    C = {**H, "Authorization": "Bearer ctl"}

    def ask(repo):
        return sb.get("/c/v1/push-eligible", headers=C, params={"repo": repo})
    assert sb.get("/c/v1/push-eligible", headers=H, params={"repo": "octo/a"}).status_code == 403  # the sandbox may not ask
    assert ask("octo/a").json() == {"eligible": True, "reason": "ok", "kind": "gate"}
    assert sb.get("/v1/push-eligible", headers=H, params={"repo": "octo/a"}).json()["kind"] == "gate"  # the workspace may ask too (adopt-fork)
    assert sb.get("/v1/push-eligible", headers=C, params={"repo": "octo/a"}).status_code == 403  # the controller identity is not the sandbox
    assert ask("octo/unlisted").json() == {"eligible": False, "reason": "not_listed"}
    assert ask("octo/mine").json() == {"eligible": False, "reason": "denied"}  # a member with push off
    assert ask("not a repo").status_code == 400
    r.broker.life.set_stopped(True)
    assert ask("octo/a").json() == {"eligible": False, "reason": "stopped"}


def prstatus(sb, **q):
    return sb.get("/v1/pr-status", headers=H, params={"repo": "octo/a", "number": 1, **q})


def test_pr_status_reports_the_state_and_refuses_the_rest(rig):
    r, sb = rig
    assert prstatus(sb).status_code == 403  # no such PR
    pr(r)
    assert prstatus(sb).json() == {"state": "pending", "rule": ""}
    r.fake.pulls[0]["comments"] = [{"body": "spec-merge: needs-human: size", "user": {"type": "User"}, "author_association": "OWNER"}]
    assert prstatus(sb).json() == {"state": "needs-human", "rule": "size"}
    r.fake.pulls[0]["merged"] = True
    assert prstatus(sb).json() == {"state": "merged", "rule": ""}
    assert prstatus(sb, repo="octo/mine").status_code == 403
    for bad in ({"repo": "nope"}, {"number": "x"}, {"number": "0"}, {"number": "-1"}):
        assert prstatus(sb, **bad).status_code == 400
    assert sb.get("/v1/pr-status", params={"repo": "octo/a", "number": 1}).status_code in (400, 401)


def test_pr_status_is_off_during_a_stop(rig):
    r, sb = rig
    pr(r)
    r.broker.life.set_stopped(True)
    assert prstatus(sb).status_code == 403
