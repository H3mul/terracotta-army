import asyncio
import io
import json

import pytest
from fake_github import FakeGitHub, new_keypair
from starlette.testclient import TestClient
from typer.testing import CliRunner

from terracotta_general import CONTRACT_VERSION, cli, ruleset
from terracotta_general.api import admin_app, sandbox_app
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.github import App
from terracotta_general.grants import Grants
from terracotta_general.harden import Hardens
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.policy import Profile
from terracotta_general.pushes import PushGrants
from terracotta_general.requests import RequestStore
from terracotta_general.standing import StandingRead

PRIV, PUB = new_keypair()
SANDBOX = "system:serviceaccount:ws:sandbox"
TEXT = """
read: {standing: {allow: ["octo/mine"]}}
write: {push: {allow: ["octo/a", "octo/b", "octo/c", "octo/d", "octo/e", "octo/frozen", "octo/nopush", "octo/nowrite", "octo/crit", "octo/secret", "octo/zzz", "octo/x", "octo/ok", "octo/app"], deny: ["octo/denied"], gate: ["octo/private-spec"]}}
critical: ["octo/crit"]
"""
H = {"X-Contract-Version": str(CONTRACT_VERSION), "Authorization": "Bearer good"}
runner = CliRunner()


class Auth:
    async def identify(self, t):
        return SANDBOX if t == "good" else "ctrl" if t == "ctl" else None


@pytest.fixture
def rig(monkeypatch, tmp_path):
    fake = FakeGitHub(PUB, {1: ("octo", ["mine", "a", "legacy", "crit"])})
    prop = tmp_path / "p.yaml"
    prop.write_text(TEXT)
    life = Lifecycle(str(tmp_path / "s.json"), str(prop))
    life.reload()
    buf = io.StringIO()
    fake.audit_buf = buf
    store, audit = RequestStore(), AuditLog(buf)
    app = App(fake.client_id, PRIV, fake.client(), audit=audit)
    pusher = App(fake.client_id, PRIV, fake.client(), audit=audit)
    grants = Grants(app, store, life.policy, audit)

    pushes = PushGrants(pusher, life.policy, audit, Ledger(str(tmp_path / "pt.json"), pusher, audit),
                        paused=lambda: life.stopped)
    hardens = Hardens(pushes, life.policy)
    b = Broker(life.policy, store, audit, Auth(), SANDBOX, StandingRead(app, life.policy, audit), grants, life, app,
               None, None, pusher, pushes, hardens)
    asyncio.run(b.standing.refresh())
    with TestClient(admin_app(b), base_url="http://broker") as admin, TestClient(sandbox_app(b)) as sb:
        monkeypatch.setattr(cli, "admin_client", lambda: admin)
        yield b, fake, sb


def cred(sb, repo):
    return sb.post("/v1/credential", headers=H, json={"host": "github.com", "path": repo, "username": "writer"})


def harden(fake, repo):
    fake.rulesets[repo] = [{**r, "id": i} for i, r in enumerate(ruleset.build(Profile()), 1)]


def test_confined_repo_gets_a_push_token_with_no_card(rig):
    b, fake, sb = rig
    harden(fake, "octo/a")
    r = cred(sb, "octo/a")
    assert r.status_code == 200 and r.json()["password"].startswith("ghs_")
    assert fake.tokens[r.json()["password"]]["perms"]["contents"] == "write"
    assert not b.store.all()  # no approval was started


def test_unconfined_repo_is_refused_with_the_push_yourself_hint(rig):
    b, _f, sb = rig
    r = cred(sb, "octo/a")  # eligible for push, not confined: no approval exists any more (D22)
    assert r.status_code == 403 and "from their own machine" in r.json()["hint"]  # generic: no ruleset detail leaks
    assert not b.store.all()
    r = cred(sb, "other/x")  # not admitted by write.push.allow either: the same hint
    assert r.status_code == 403 and "from their own machine" in r.json()["hint"]


def test_a_denied_repo_says_policy_and_a_critical_one_without_its_entry_says_push_yourself(rig):
    _b, _f, sb = rig
    assert "refused by policy" in cred(sb, "octo/denied").json()["hint"]
    assert "not repo-onboarded" in cred(sb, "octo/crit").json()["hint"]  # critical needs its own write.push.critical entry


def test_critical_repo_without_its_own_entry_is_never_pushed(rig):
    _b, fake, sb = rig
    harden(fake, "octo/crit")
    assert cred(sb, "octo/crit").status_code == 403


def test_pending_feed_carries_the_notices_for_the_controller(rig):
    b, _f, sb = rig
    cred(sb, "octo/a")  # not confined: a notice with the fix
    out = sb.get("/c/v1/pending", headers=H)
    assert out.status_code == 403  # the sandbox is not the controller
    notes = b.pushes.feed()
    assert "scripts/repo-onboard.sh octo/a" in notes[0]["text"]


def test_stop_revokes_push_tokens(rig):
    b, fake, sb = rig
    harden(fake, "octo/a")
    tok = cred(sb, "octo/a").json()["password"]
    with TestClient(admin_app(b)) as admin:
        out = admin.post("/admin/stop").json()
    assert out["revoked"] >= 1 and not out["errors"] and fake.tokens[tok]["revoked"]
    assert cred(sb, "octo/a").status_code == 503


def test_status_and_check_show_the_push_tier(rig):
    _b, fake, sb = rig
    harden(fake, "octo/a")
    cred(sb, "octo/a")
    out = runner.invoke(cli.app, ["status"]).output
    assert "push tier: on (1 live token(s))" in out and "octo/a" in out
    assert "eligible and confined" in runner.invoke(cli.app, ["check", "octo/a"]).output
    assert "critical repo" in runner.invoke(cli.app, ["check", "octo/crit"]).output


def test_cli_onboard_check_list_and_apply_is_gone(rig):
    _b, fake, sb = rig
    fake.branches["octo/a"] = ["main", "release/1"]
    out = runner.invoke(cli.app, ["repo-onboard", "check", "octo/a"]).output
    assert "confined: no" in out and "release/1" in out
    listed = runner.invoke(cli.app, ["repo-onboard", "list"]).output
    assert "octo/a" in listed and "not confined" in listed and "octo/crit" in listed
    assert "scripts/repo-onboard.sh" in out  # A14: the check says where onboarding happens
    assert runner.invoke(cli.app, ["repo-onboard", "apply", "octo/a"]).exit_code == 2  # no such command any more
    assert cred(sb, "octo/a").status_code == 403


def test_harden_is_not_reachable_from_the_sandbox(rig):
    _b, _f, sb = rig
    assert sb.post("/admin/repo-onboard", headers=H, json={"repos": ["octo/a"], "apply": True}).status_code == 404


def test_harden_bad_inputs(rig):
    _b, _f, _ = rig
    with TestClient(admin_app(rig[0])) as admin:
        assert admin.post("/admin/repo-onboard", json={"repos": ["nope"]}).status_code == 400
        assert admin.post("/admin/repo-onboard", json={"repos": ["octo/a"], "apply": True, "token": "x"}).status_code == 200  # ignored: check only
        assert admin.get("/admin/repo-onboard/zzzz").status_code == 404


def notify(sb, **body):
    return sb.post("/v1/notify", headers=H, json={"kind": "pr", "repo": "octo/a", "number": 1, **body})


def test_notify_posts_a_verified_pr_and_refuses_the_rest(rig):
    b, fake, sb = rig
    assert notify(sb).status_code == 403  # no such PR yet
    fake.pulls.append({"repo": "octo/a", "head": "ta/x", "base": "main", "title": "t"})
    r = notify(sb)
    assert r.status_code == 200 and r.json() == {"posted": True}
    assert any(n["id"] == "pr-octo/a-1" for n in b.pushes.feed())
    assert notify(sb, repo="octo/crit").status_code == 403  # critical: never the push tier
    for bad in ({"kind": "x"}, {"repo": "nope"}, {"number": "1"}, {"number": True}, {"number": 0}):
        assert notify(sb, **bad).status_code == 400
    assert sb.post("/v1/notify", json={}).status_code in (400, 401)  # unauthenticated


def test_notify_is_off_during_a_stop(rig):
    b, fake, sb = rig
    fake.pulls.append({"repo": "octo/a", "head": "ta/x", "base": "main", "title": "t"})
    b.life.set_stopped(True)
    assert notify(sb).status_code == 403 and not b.pushes.feed()


def test_onboard_template_matches_the_profile(rig):
    out = json.loads(runner.invoke(cli.app, ["repo-onboard", "template"]).output)
    assert out == ruleset.build(Profile())


def test_onboard_takes_at_most_twenty_repos(rig):
    with TestClient(admin_app(rig[0])) as admin:
        too_many = [f"octo/r{i}" for i in range(21)]
        assert admin.post("/admin/repo-onboard", json={"repos": too_many}).status_code == 400
        assert admin.post("/admin/repo-onboard", json={"repos": []}).status_code == 400


def test_the_workspace_has_no_onboarding_request_route(rig):
    _b, _f, sb = rig
    assert sb.post("/v1/onboard", headers=H, json={"repos": ["octo/a"]}).status_code == 404  # D22: onboarding is the operator's


def test_push_eligible_is_a_read_only_controller_route_with_fixed_word_reasons(rig):
    b, fake, sb = rig
    b.controller_identity = "ctrl"
    C = {**H, "Authorization": "Bearer ctl"}
    ask = lambda repo: sb.get("/c/v1/push-eligible", headers=C, params={"repo": repo})
    assert sb.get("/c/v1/push-eligible", headers=H, params={"repo": "octo/a"}).status_code == 403  # the sandbox may not ask
    assert ask("octo/a").json() == {"eligible": False, "reason": "not_confined"}
    assert sb.get("/v1/push-eligible", headers=H, params={"repo": "octo/a"}).json()["reason"] == "not_confined"  # the workspace may ask too (adopt-fork)
    assert sb.get("/v1/push-eligible", headers=C, params={"repo": "octo/a"}).status_code == 403  # the controller identity is not the sandbox
    harden(fake, "octo/a")
    assert ask("octo/a").json() == {"eligible": True, "reason": "ok"}
    assert ask("octo/unlisted").json() == {"eligible": False, "reason": "not_listed"}
    assert ask("octo/crit").json()["reason"] in {"denied", "not_listed", "not_confined"}
    assert ask("not a repo").status_code == 400
    assert ask("octo/private-spec").json() == {"eligible": True, "reason": "ok", "kind": "gate"}  # ta-git-gate G8: pushes go to the gate
    assert sb.get("/v1/push-eligible", headers=H, params={"repo": "octo/private-spec"}).json()["kind"] == "gate"
    assert "kind" not in ask("octo/a").json()  # token repos keep the old shape
    assert not b.pushes._held  # nothing was handed out or kept for the answer


def prstatus(sb, **q):
    return sb.get("/v1/pr-status", headers=H, params={"repo": "octo/a", "number": 1, **q})


def test_pr_status_reports_the_state_and_refuses_the_rest(rig):
    _b, fake, sb = rig
    assert prstatus(sb).status_code == 403  # no such PR
    fake.pulls.append({"repo": "octo/a", "head": "ta/x", "base": "main", "title": "t"})
    assert prstatus(sb).json() == {"state": "pending", "rule": ""}
    fake.pulls[0]["merged"] = True
    assert prstatus(sb).json() == {"state": "merged", "rule": ""}
    assert prstatus(sb, repo="octo/crit").status_code == 403
    for bad in ({"repo": "nope"}, {"number": "x"}, {"number": "0"}, {"number": "-1"}):
        assert prstatus(sb, **bad).status_code == 400
    assert sb.get("/v1/pr-status", params={"repo": "octo/a", "number": 1}).status_code in (400, 401)


def test_pr_status_is_off_during_a_stop(rig):
    b, fake, sb = rig
    fake.pulls.append({"repo": "octo/a", "head": "ta/x", "base": "main", "title": "t"})
    b.life.set_stopped(True)
    assert prstatus(sb).status_code == 403
