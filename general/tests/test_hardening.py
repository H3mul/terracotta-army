"""ta-general-hardening: revocation that cannot be lost, policy as a standing condition,
loud policy loading, and a sandbox API that cannot starve the operator."""

import asyncio
import io
import json

import httpx
import pytest
from fake_github import FakeGitHub, new_keypair
from starlette.testclient import TestClient

from terracotta_general import CONTRACT_VERSION, api
from terracotta_general.api import admin_app, apply_policy, sandbox_app
from terracotta_general.audit import AuditLog, repair_tail, resume_point
from terracotta_general.auth import TokenReview
from terracotta_general.broker import Broker
from terracotta_general.github import App, GitHubError
from terracotta_general.grants import Grants
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.policy import Policy
from terracotta_general.requests import RequestStore
from terracotta_general.standing import StandingRead

PRIV, PUB = new_keypair()
SANDBOX = "system:serviceaccount:ws:sandbox"
V1 = 'read: {standing: {allow: ["octo/mine"]}, adhoc: {allow: ["octo/*"]}}'
NOADHOC = 'read: {standing: {allow: ["octo/mine"]}}'
V2 = 'read: {standing: {allow: ["octo/mine", "octo/other"]}, adhoc: {allow: ["octo/*"]}}'


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


class Auth:
    async def identify(self, t):
        return SANDBOX if t == "good" else None


class Rig:
    def __init__(self, tmp, text=V1):
        self.tmp, self.clk = tmp, Clock()
        self.fake = FakeGitHub(PUB, {1: ("octo", ["mine", "other", "third"])}, clock=self.clk)
        self.buf = io.StringIO()
        self.audit = AuditLog(self.buf)
        self.prop = tmp / "p.yaml"
        self.prop.write_text(text)
        self.boot()

    def boot(self):
        """(Re)start the broker's read side on the same disk files."""
        self.life = Lifecycle(str(self.tmp / "s.json"), str(self.prop), self.clk)
        self.life.reload()
        self.app = App(self.fake.client_id, PRIV, self.fake.client())
        self.ledger = Ledger(str(self.tmp / "r.json"), self.app, self.audit, self.clk)
        self.store = RequestStore(self.clk)
        self.grants = Grants(self.app, self.store, self.life.policy, self.audit, self.clk, ledger=self.ledger)
        self.standing = StandingRead(self.app, self.life.policy, self.audit, self.clk, ledger=self.ledger)
        self.b = Broker(self.life.policy, self.store, self.audit, Auth(), SANDBOX, self.standing, self.grants,
                        self.life, self.app)

    def live(self):
        return [t for t, v in self.fake.tokens.items() if not v["revoked"]]


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    asyncio.run(r.standing.refresh())
    return r


def run(c):
    return asyncio.run(c)


# --- 1. revocation that cannot be lost -----------------------------------------------------

@pytest.mark.parametrize("status,ok", [(204, True), (404, True), (401, False), (403, False), (429, False), (500, False)])
def test_revoke_only_counts_confirmed_answers(rig, status, ok):
    tok = run(rig.app.installation_token(1, ["mine"], {"metadata": "read"}))
    rig.fake.revoke_status = status
    if ok:
        run(rig.app.revoke(tok))
    else:
        with pytest.raises(GitHubError):
            run(rig.app.revoke(tok))


def test_a_failed_revoke_is_kept_and_retried_not_lost(rig):
    run(rig.grants.grant_read("octo/other", "1h", "op"))
    rid = rig.store.active("octo/other", "read")[0].id
    token = rig.grants._tokens[rid][0].value
    rig.fake.revoke_status = 500
    run(rig.grants.revoke("octo/other", "read"))
    assert not run(rig.grants.token_for("octo/other"))  # not served any more
    assert rig.grants.pending() == 1 and not rig.fake.tokens[token]["revoked"]
    rig.fake.revoke_status = None
    run(rig.grants.sweep())  # backoff not yet due: still pending
    run(rig.ledger.sweep(force=True))
    assert rig.grants.pending() == 0 and rig.fake.tokens[token]["revoked"]


def test_leftover_read_tokens_are_revoked_at_the_next_start(rig):
    run(rig.grants.grant_read("octo/other", "1h", "op"))
    assert len(rig.live()) >= 2  # the standing token and the grant's
    rig.boot()  # a crash or restart: nothing owns the tokens any more
    run(rig.grants.sweep())
    assert rig.live() == [] and rig.grants.pending() == 0
    assert json.loads((rig.tmp / "r.json").read_text()) == {}


def test_read_token_file_is_0600(rig):
    assert ((rig.tmp / "r.json").stat().st_mode & 0o777) == 0o600


def test_returned_expiry_never_outlives_the_grant(rig):
    req = run(rig.grants.grant_read("octo/other", "10m", "op"))
    tok = run(rig.grants.token_for("octo/other"))
    assert tok.expires_at == req.grant_ends and tok.expires_at < rig.clk.t + 3600


# --- 2. policy is a standing condition -----------------------------------------------------

def test_a_denied_repo_is_not_served_even_if_apply_and_refresh_fail(rig):
    run(rig.grants.grant_read("octo/third", "1h", "op"))
    assert rig.standing.token_for("octo/mine") and run(rig.grants.token_for("octo/third"))
    rig.prop.write_text('read: {standing: {allow: ["octo/other"]}}')  # drops both
    rig.life.reload()  # applied in memory; nothing revoked, nothing refreshed
    assert rig.standing.token_for("octo/mine") is None
    assert run(rig.grants.token_for("octo/third")) is None


def test_apply_stays_pending_until_the_refresh_works(rig):
    rig.prop.write_text(V2)
    rig.fake.suspended.add(1)  # GitHub refuses new tokens: the standing refresh fails
    assert run(apply_policy(rig.b)) is True and rig.life.pending
    rig.fake.suspended.clear()
    assert run(apply_policy(rig.b)) is True and not rig.life.pending  # retried with no new change
    assert rig.standing.token_for("octo/other")
    assert run(apply_policy(rig.b)) is False


# --- 3. policy loading ---------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "read: [unclosed",
    'read: {standing: {allow: ["a/b"]}}\nread: {standing: {allow: []}}',
    'write: {deny: ["a/c"], deny: []}',
    "write: {permissions: [contents, administration]}",  # removed with the approved tier (D22)
])
def test_bad_policy_text_is_a_value_error(text):
    with pytest.raises(ValueError):
        Policy.load(text)


def test_a_read_deny_also_blocks_push():
    pol = Policy.load('read: {standing: {deny: ["octo/secret"]}}\nwrite: {push: {allow: ["octo/a", "octo/b", "octo/c", "octo/d", "octo/e", "octo/frozen", "octo/nopush", "octo/nowrite", "octo/crit", "octo/secret", "octo/zzz", "octo/x", "octo/ok", "octo/app"]}}')
    assert not pol.push_eligible("octo/secret").allowed and pol.push_eligible("octo/ok").allowed


def test_invalid_file_is_reannounced_hourly(tmp_path):
    r = Rig(tmp_path)
    r.prop.write_text("read: [unclosed")
    run(apply_policy(r.b))
    run(apply_policy(r.b))
    assert r.buf.getvalue().count("invalid, keeping") == 1
    r.clk.t += 3601
    run(apply_policy(r.b))
    assert r.buf.getvalue().count("invalid, keeping") == 2


# --- 4. the sandbox API cannot starve the operator -----------------------------------------

def test_unauthenticated_refusals_are_audited_within_a_budget(rig, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(api.time, "time", lambda: now[0])
    c = TestClient(sandbox_app(rig.b))
    for _ in range(api.REFUSALS_PER_MINUTE + 40):
        assert c.post("/v1/credential", headers={"X-Contract-Version": str(CONTRACT_VERSION)}, json={}).status_code == 401
    before = rig.buf.getvalue().count('"event":"refused"')
    assert before <= api.REFUSALS_PER_MINUTE + 1
    now[0] += 61
    c.post("/v1/credential", headers={"X-Contract-Version": str(CONTRACT_VERSION)}, json={})
    assert "suppressed 40 refusals" in rig.buf.getvalue()


def test_a_non_ascii_digit_contract_header_is_a_400(rig):
    c = TestClient(sandbox_app(rig.b))
    r = c.post("/v1/credential", headers={"X-Contract-Version": "²".encode(), "Authorization": "Bearer good"}, json={})
    assert r.status_code == 400


def test_403_hint_does_not_reveal_policy_patterns(tmp_path):
    r = Rig(tmp_path, 'read: {standing: {allow: ["octo/mine"], deny: ["octo/secret-*"]}}')
    c = TestClient(sandbox_app(r.b))
    h = {"X-Contract-Version": str(CONTRACT_VERSION), "Authorization": "Bearer good"}
    out = c.post("/v1/credential", headers=h, json={"host": "github.com", "path": "octo/secret-x"}).json()
    assert "secret-*" not in json.dumps(out) and "not readable" in out["hint"]


def test_audit_chain_advances_only_after_every_sink_has_the_record():
    class Full(io.StringIO):
        def write(self, s):
            raise OSError("no space left on device")

    log = AuditLog(io.StringIO(), Full())
    head = log.head
    with pytest.raises(OSError):
        log.write("start")
    assert log.head == head


def test_a_torn_audit_tail_is_cut_and_anything_else_still_refuses(tmp_path):
    f = tmp_path / "audit"
    good = io.StringIO()
    log = AuditLog(good)
    log.write("start")
    log.write("stop")
    f.write_text(good.getvalue() + '{"seq":3,"ts":1,"event":"gra')
    assert repair_tail(f) is True
    assert resume_point(f.read_text().splitlines())[1] == 2
    assert repair_tail(f) is False
    f.write_text(good.getvalue().replace('"stop"', '"stoP"'))
    with pytest.raises(Exception):  # noqa: B017 - AuditError: damage before the tail is not repaired
        resume_point(f.read_text().splitlines())


def test_token_review_negatives_are_cached_briefly(tmp_path):
    calls, clk = [], Clock()
    (tmp_path / "tok").write_text("broker-token")

    def handler(req):
        calls.append(1)
        return httpx.Response(200, json={"status": {"authenticated": False}})

    tr = TokenReview("aud", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                     broker_token_path=tmp_path / "tok", clock=clk)
    assert run(tr.identify("junk")) is None and run(tr.identify("junk")) is None
    assert len(calls) == 1
    clk.t += 11
    run(tr.identify("junk"))
    assert len(calls) == 2


# --- 6. stop and resume --------------------------------------------------------------------

def test_stop_runs_every_step_and_reports_each_failure(rig):
    run(rig.grants.grant_read("octo/other", "1h", "op"))
    rig.fake.revoke_status = 500
    out = TestClient(admin_app(rig.b)).post("/admin/stop").json()
    assert "read-token-revoke-pending" in out["errors"]
    assert out["suspended"] == 1 and rig.fake.suspended == {1}  # suspension still happened


def test_stop_with_an_unwritable_state_file_still_revokes(rig, tmp_path):
    rig.life._path = tmp_path / "nodir" / "x" / "s.json"
    (tmp_path / "nodir").write_text("a file, so mkdir fails")
    out = TestClient(admin_app(rig.b)).post("/admin/stop").json()
    assert "state-not-saved" in out["errors"] and rig.life.stopped and out["suspended"] == 1


def test_resume_unsuspends_only_what_stop_suspended(rig):
    c = TestClient(admin_app(rig.b))
    rig.fake.inst[2] = ("other-org", ["x"])
    rig.fake.suspended.add(2)  # the operator suspended this one on purpose
    c.post("/admin/stop")
    assert rig.life.suspended == [1]
    c.post("/admin/resume")
    assert rig.fake.suspended == {2} and not rig.life.stopped
