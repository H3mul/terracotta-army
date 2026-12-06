import asyncio
import io
import json
import time

import pytest
from fake_github import FakeGitHub, new_keypair
from starlette.testclient import TestClient
from typer.testing import CliRunner

from terracotta_general import CONTRACT_VERSION, cli, ruleset
from terracotta_general.api import admin_app, sandbox_app
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.github import App, Writer
from terracotta_general.grants import Grants
from terracotta_general.harden import Hardens
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.policy import Profile
from terracotta_general.pushes import PushGrants
from terracotta_general.requests import RequestStore
from terracotta_general.standing import StandingRead
from terracotta_general.writes import WriteGrants

PRIV, PUB = new_keypair()
SANDBOX = "system:serviceaccount:ws:sandbox"
TEXT = """
read: {standing: {allow: ["octo/mine"]}}
write: {allow: ["octo/legacy"], push: {allow: ["octo/*"]}}
critical: ["octo/crit"]
"""
H = {"X-Contract-Version": str(CONTRACT_VERSION), "Authorization": "Bearer good"}
runner = CliRunner()


class Auth:
    async def identify(self, t):
        return SANDBOX if t == "good" else None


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

    async def sleep(_):
        await asyncio.sleep(0.01)
        if fake.devices:
            fake.approve("approved")

    writer = Writer(fake.client_id, fake.writer_secret, fake.client(), audit=audit, sleep=sleep)
    writes = WriteGrants(writer, store, life.policy, audit, str(tmp_path / "w.json"), grants.spend,
                         paused=lambda: life.stopped)
    pushes = PushGrants(pusher, life.policy, audit, Ledger(str(tmp_path / "pt.json"), pusher, audit),
                        paused=lambda: life.stopped)
    hardens = Hardens(writer, pushes, life.policy, audit, paused=lambda: life.stopped, approvers=("octo",))
    b = Broker(life.policy, store, audit, Auth(), SANDBOX, StandingRead(app, life.policy, audit), grants, life, app,
               writes, None, None, pusher, pushes, hardens)
    asyncio.run(b.standing.refresh())
    monkeypatch.setattr(cli, "POLL", 0.01)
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
    assert not b.store.all() and not fake.devices  # no approval was started


def test_unconfined_repo_falls_back_to_the_approved_tier_only_if_allowed(rig):
    _b, _f, sb = rig
    assert cred(sb, "octo/a").status_code == 403  # eligible for push, not confined, not in write.allow
    assert "write refused" in cred(sb, "octo/a").json()["hint"]  # generic: no ruleset detail leaks to the sandbox
    r = cred(sb, "octo/legacy")  # not confined either, but write.allow admits it: the usual approval
    assert r.status_code == 202 and r.json()["state"] == "pending"


def test_critical_repo_is_never_pushed(rig):
    _b, fake, sb = rig
    harden(fake, "octo/crit")
    assert cred(sb, "octo/crit").status_code == 403


def test_pending_feed_carries_the_notices_for_the_controller(rig):
    b, _f, sb = rig
    cred(sb, "octo/a")  # not confined: a notice with the fix
    out = sb.get("/c/v1/pending", headers=H)
    assert out.status_code == 403  # the sandbox is not the controller
    notes = b.pushes.feed()
    assert "scripts/onboard.sh octo/a" in notes[0]["text"]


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


def test_cli_onboard_check_list_apply(rig):
    _b, fake, sb = rig
    fake.branches["octo/a"] = ["main", "release/1"]
    out = runner.invoke(cli.app, ["onboard", "check", "octo/a"]).output
    assert "confined: no" in out and "release/1" in out
    listed = runner.invoke(cli.app, ["onboard", "list"]).output
    assert "octo/a" in listed and "not confined" in listed and "octo/crit" in listed
    r = runner.invoke(cli.app, ["onboard", "apply", "octo/a"])
    assert r.exit_code == 0 and "On your phone open" in r.output and "hardened" in r.output and "Onboarding 1 repo(s)" in r.output
    assert cred(sb, "octo/a").status_code == 200  # now served with no prompt
    assert "eligible and confined" in runner.invoke(cli.app, ["check", "octo/a"]).output


def test_harden_is_not_reachable_from_the_sandbox(rig):
    _b, _f, sb = rig
    assert sb.post("/admin/onboard", headers=H, json={"repos": ["octo/a"], "apply": True}).status_code == 404


def test_harden_bad_inputs(rig):
    _b, _f, _ = rig
    with TestClient(admin_app(rig[0])) as admin:
        assert admin.post("/admin/onboard", json={"repos": ["nope"]}).status_code == 400
        assert admin.post("/admin/onboard", json={"repos": ["octo/a"], "apply": "yes"}).status_code == 400
        assert admin.get("/admin/onboard/zzzz").status_code == 404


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
    out = json.loads(runner.invoke(cli.app, ["onboard", "template"]).output)
    assert out == ruleset.build(Profile())


def test_onboard_takes_at_most_twenty_repos(rig):
    with TestClient(admin_app(rig[0])) as admin:
        too_many = [f"octo/r{i}" for i in range(21)]
        assert admin.post("/admin/onboard", json={"repos": too_many}).status_code == 400
        assert admin.post("/admin/onboard", json={"repos": []}).status_code == 400


def test_workspace_onboard_request_card_and_status(rig):
    b, fake, sb = rig
    r = sb.post("/v1/onboard", headers=H, json={"repos": ["octo/a", "octo/legacy"]})
    assert r.status_code == 202
    rid = r.json()["request"]
    assert "user_code" not in r.text  # the code goes to the operator's chat only
    assert [c["request"] for c in b.hardens.pending_cards()["pending"]] == [rid]
    for _ in range(200):  # the flow runs on the test client's own loop; the fake phone approves at once
        out = sb.get(f"/v1/onboard/{rid}", headers=H).json()
        if out["state"] != "pending":
            break
        time.sleep(0.02)
    assert out["state"] == "done" and set(out["results"]) == {"octo/a", "octo/legacy"}
    assert len(fake.rulesets["octo/a"]) == 2
    assert sb.get("/v1/onboard/00000000", headers=H).status_code == 404


def test_workspace_onboard_request_refusals_are_generic_and_audited(rig):
    b, _f, sb = rig
    assert sb.post("/v1/onboard", headers=H, json={"repos": ["nope"]}).status_code == 400
    assert sb.post("/v1/onboard", headers=H, json={"repos": []}).status_code == 400
    r = sb.post("/v1/onboard", headers=H, json={"repos": ["other/x"]})  # not allowed by policy
    assert r.status_code == 403 and "other/x" not in r.text and "write.push" not in r.text
    assert sb.post("/v1/onboard", headers={**H, "Authorization": "Bearer bad"}, json={"repos": ["octo/a"]}).status_code == 401
    # an operator-started request is not readable from the workspace
    with TestClient(admin_app(b)) as admin:
        rid = admin.post("/admin/onboard", json={"repos": ["octo/a"], "apply": True}).json()["id"]
    assert sb.get(f"/v1/onboard/{rid}", headers=H).status_code == 404


def test_apply_is_refused_when_device_flow_is_off(rig):
    b, _f, _sb = rig
    b.hardens._device_flow = False
    r = runner.invoke(cli.app, ["onboard", "apply", "octo/a"])
    assert r.exit_code == 1 and "scripts/onboard.sh" in r.output


TOKEN = "gho_" + "a" * 36


def test_onboard_with_the_operators_own_token(rig):
    b, fake, sb = rig
    fake.users[TOKEN] = {"revoked": False, "login": "octo", "oauth": True}
    r = runner.invoke(cli.app, ["onboard", "apply", "octo/a", "--token-stdin"], input=TOKEN)
    assert r.exit_code == 0 and "octo/a: hardened" in r.output, r.output
    assert cred(sb, "octo/a").status_code == 200 and "octo/a" in b.pushes._attested  # attested in-band
    assert TOKEN not in json.dumps(b.hardens.status(next(iter(b.hardens._state)))) and TOKEN not in fake.audit_buf.getvalue() and TOKEN not in json.dumps(b.hardens.feed())


def test_onboard_token_must_be_an_operator_and_well_formed(rig):
    b, fake, _sb = rig
    fake.users[TOKEN] = {"revoked": False, "login": "octo", "oauth": True}
    b.hardens._approvers = frozenset({"someone-else"})
    r = runner.invoke(cli.app, ["onboard", "apply", "octo/a", "--token-stdin"], input=TOKEN)
    assert r.exit_code == 1 and "not an operator" in r.output
    assert runner.invoke(cli.app, ["onboard", "apply", "octo/a", "--token-stdin"], input="short").exit_code == 1
