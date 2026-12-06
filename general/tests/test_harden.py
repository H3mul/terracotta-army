import asyncio
import functools
import io
import json

import pytest
from fake_github import FakeGitHub, new_keypair

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, Writer
from terracotta_general.harden import Hardens
from terracotta_general.ledger import Ledger
from terracotta_general.policy import Policy
from terracotta_general.pushes import PushGrants

PRIV, PUB = new_keypair()
POLICY = Policy.load("write: {push: {allow: ['octo/*']}}")


def sync(f):
    @functools.wraps(f)
    def run(*a, **k):
        return asyncio.run(f(*a, **k))
    return run


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


class Rig:
    def __init__(self, tmp_path, outcome="approved", approvers=("octo",)):
        self.clk, self.buf = Clock(), io.StringIO()
        self.fake = FakeGitHub(PUB, {1: ("octo", ["a", "b"])}, clock=self.clk)
        self.audit, self.stopped = AuditLog(self.buf), False

        async def sleep(n):
            self.clk.t += n
            if self.fake.devices:
                self.fake.approve(outcome)

        self.writer = Writer(self.fake.client_id, self.fake.writer_secret, self.fake.client(), clock=self.clk,
                             audit=self.audit, sleep=sleep)
        app = App(self.fake.client_id, PRIV, self.fake.client())
        self.pushes = PushGrants(app, lambda: POLICY, self.audit, Ledger(str(tmp_path / "p.json"), app, self.audit),
                                 paused=lambda: self.stopped, clock=self.clk)
        self.h = Hardens(self.writer, self.pushes, lambda: POLICY, self.audit, paused=lambda: self.stopped,
                         approvers=approvers, clock=self.clk)

    async def apply(self, repo="octo/a"):
        rid, dc = await self.h.begin(repo, "operator")
        await asyncio.gather(*self.h._flows.values(), return_exceptions=True)
        return self.h.status(rid), dc

    def live(self):
        return [t for t, v in {**self.fake.tokens, **self.fake.users}.items() if not v["revoked"]]


@sync
async def test_dry_run_shows_what_would_change_without_a_login(tmp_path):
    r = Rig(tmp_path)
    r.fake.branches["octo/a"] = ["main", "release/1"]
    out = await r.h.dry_run("octo/a")
    assert out["eligible"] and "no active ruleset" in out["confined"]
    assert out["will_write"] == ["ta-confinement", "ta-confinement-tags"] and out["branches"] == ["release/1"]
    assert not r.fake.devices and r.fake.rulesets["octo/a"] == []


@sync
async def test_apply_writes_the_rulesets_and_the_repo_becomes_eligible(tmp_path):
    r = Rig(tmp_path)
    assert (await r.pushes.token_for("octo/a", "s"))[0] is None
    st, dc = await r.apply()
    assert st["state"] == "done" and st["reason"] == "hardened" and dc.user_code
    assert [x["name"] for x in r.fake.rulesets["octo/a"]] == ["ta-confinement", "ta-confinement-tags"]
    assert r.live() == []  # the administration token and its parent are gone
    admin = [v for v in r.fake.tokens.values() if v["perms"] == {"administration": "write"}]
    assert len(admin) == 1 and admin[0]["repos"] == ["a"]  # one repo only
    assert (await r.pushes.token_for("octo/a", "s"))[0]
    log = r.buf.getvalue()
    assert "ghu_" not in log and "ghr_" not in log


@sync
async def test_apply_twice_updates_in_place(tmp_path):
    r = Rig(tmp_path)
    await r.apply()
    ids = [x["id"] for x in r.fake.rulesets["octo/a"]]
    st, _ = await r.apply()
    assert st["reason"] == "hardened" and [x["id"] for x in r.fake.rulesets["octo/a"]] == ids


@sync
async def test_someone_elses_login_finishing_the_code_is_refused(tmp_path):
    r = Rig(tmp_path)
    r.fake.approver = "mallory"
    st, _ = await r.apply()
    assert st["state"] == "failed" and st["reason"] == "approver-not-operator"
    assert r.fake.rulesets.get("octo/a", []) == [] and r.live() == []


@sync
async def test_admin_app_must_be_installed_on_the_repo(tmp_path):
    r = Rig(tmp_path)
    r.fake.writer_inst = set()
    st, _ = await r.apply()
    assert st["reason"] == "admin-not-installed" and r.live() == []


@sync
async def test_denied_login_changes_nothing(tmp_path):
    r = Rig(tmp_path, outcome="denied")
    st, _ = await r.apply()
    assert st["state"] == "failed" and st["reason"] == "device-denied" and r.fake.rulesets.get("octo/a", []) == []


@sync
async def test_token_broader_than_asked_is_revoked_and_nothing_is_written(tmp_path):
    r = Rig(tmp_path)
    r.fake.broaden_scoped = True  # the answer claims contents beyond administration
    r.fake.writer_perms["contents"] = "write"
    st, _ = await r.apply()
    assert st["state"] == "failed" and r.live() == [] and r.fake.rulesets.get("octo/a", []) == []


@sync
async def test_ci_exposure_is_reported_not_fixed(tmp_path):
    r = Rig(tmp_path)
    r.fake.workflows["octo/a"] = {"w.yml": "on: push\njobs: {a: {runs-on: x, steps: [{run: 'echo ${{ secrets.NPM }}'}]}}"}
    st, _ = await r.apply()
    assert st["state"] == "done" and st["reason"].startswith("applied, still not eligible: ci-exposed")


@sync
async def test_stop_and_duplicates(tmp_path):
    r = Rig(tmp_path, outcome="")  # nobody answers
    r.stopped = True
    with pytest.raises(PermissionError):
        await r.h.begin("octo/a", "operator")
    r.stopped = False
    await r.h.begin("octo/a", "operator")
    with pytest.raises(PermissionError):
        await r.h.begin("octo/a", "operator")
    await r.h.cancel_all()
    assert json.loads(r.buf.getvalue().splitlines()[-1])["state"] == "failed"


@sync
async def test_installed_repos_lists_the_pusher_installation(tmp_path):
    r = Rig(tmp_path)
    assert await r.pushes.installed_repos() == ["octo/a", "octo/b"] and r.live() == []
