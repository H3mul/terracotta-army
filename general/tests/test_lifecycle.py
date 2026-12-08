import asyncio
import io
import json

import httpx
import pytest
from fake_github import FakeGitHub, new_keypair
from starlette.testclient import TestClient

from terracotta_general.api import admin_app, apply_policy
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.github import App
from terracotta_general.grants import Grants
from terracotta_general.lifecycle import Lifecycle, digest
from terracotta_general.policy import Policy
from terracotta_general.requests import RequestStore
from terracotta_general.standing import StandingRead

PRIV, PUB = new_keypair()
V1 = 'read: {standing: {allow: ["octo/mine"]}, adhoc: {allow: ["octo/*"]}}'
V2 = 'read: {standing: {allow: ["octo/mine", "octo/other"]}, adhoc: {allow: ["octo/*"], max_ttl: 1h}}'


def test_digest_ignores_formatting_not_content():
    assert digest(Policy.load(V1)) == digest(Policy.load("# c\n" + V1.replace(": {", ":\n  {")))
    assert digest(Policy.load(V1)) != digest(Policy.load(V2))


def test_fresh_broker_denies_everything_until_a_valid_file_is_read(tmp_path):
    prop = tmp_path / "p.yaml"
    prop.write_text(V1)
    life = Lifecycle(str(tmp_path / "s.json"), str(prop))
    assert not life.policy().decide("octo/mine", "standing").allowed
    assert life.reload() is not None
    assert life.policy().decide("octo/mine", "standing").allowed


def test_reformat_is_a_noop_and_a_change_applies_and_survives_restart(tmp_path):
    prop, state = tmp_path / "p.yaml", str(tmp_path / "s.json")
    prop.write_text(V1)
    life = Lifecycle(state, str(prop))
    life.reload()
    prop.write_text("# c\n" + V1.replace(": {", ":\n  {"))
    assert life.reload() is None  # same parsed policy
    prop.write_text(V2)
    assert life.reload() is not None and life.policy().decide("octo/other", "standing").allowed
    assert Lifecycle(state, str(prop)).policy().decide("octo/other", "standing").allowed


def test_invalid_file_keeps_last_good_until_a_good_one_arrives(tmp_path):
    prop, state = tmp_path / "p.yaml", str(tmp_path / "s.json")
    prop.write_text(V1)
    life = Lifecycle(state, str(prop))
    life.reload()
    prop.write_text("read: {nonsense: 1}")
    assert life.reload() is None and life.invalid and life.policy().decide("octo/mine", "standing").allowed
    assert Lifecycle(state, str(tmp_path / "gone.yaml")).policy().decide("octo/mine", "standing").allowed  # restart, no file
    prop.write_text(V2)
    life.reload()
    assert life.invalid is None


def test_corrupt_state_is_not_silently_reset(tmp_path):
    (tmp_path / "s.json").write_text("{not json")
    with pytest.raises(SystemExit):
        Lifecycle(str(tmp_path / "s.json"), str(tmp_path / "p.yaml"))


def test_saved_policy_an_upgrade_no_longer_loads_denies_until_the_file_is_read(tmp_path):
    state, prop = tmp_path / "s.json", tmp_path / "p.yaml"
    state.write_text(json.dumps({"policy": 'write: {allow: ["octo/mine"]}', "stopped": True, "suspended": [7]}))  # a removed key
    prop.write_text(V1)
    life = Lifecycle(str(state), str(prop))
    assert life.invalid and life.stopped and life.suspended == [7]
    assert not life.policy().decide("octo/mine", "standing").allowed
    assert life.reload() is not None and life.invalid is None
    assert life.policy().decide("octo/mine", "standing").allowed


@pytest.fixture
def rig(tmp_path):
    fake = FakeGitHub(PUB, {1: ("octo", ["mine", "other", "third"])})
    app = App(fake.client_id, PRIV, fake.client())
    prop = tmp_path / "p.yaml"
    prop.write_text(V1)
    life = Lifecycle(str(tmp_path / "s.json"), str(prop))
    life.reload()
    store, audit = RequestStore(), AuditLog(io.StringIO())
    b = Broker(life.policy, store, audit, None, "sa", StandingRead(app, life.policy, audit),
               Grants(app, store, life.policy, audit), life)
    asyncio.run(b.standing.refresh())
    return b, prop, fake, TestClient(admin_app(b))


def test_a_changed_file_applies_revokes_what_it_forbids_and_refreshes_standing(rig):
    b, prop, _, c = rig
    asyncio.run(b.grants.grant_read("octo/other", "1h", "t"))
    before = c.get("/admin/policy").json()["active"]
    prop.write_text(V2)  # octo/other becomes standing, so the ad hoc grant is redundant
    assert asyncio.run(apply_policy(b)) is True
    assert c.get("/admin/policy").json()["active"] != before
    assert not b.store.active("octo/other", "read")
    assert b.standing.token_for("octo/other")  # standing set refreshed under the new policy
    assert asyncio.run(apply_policy(b)) is False  # nothing changed, nothing to do


def test_there_is_no_approve_route(rig):
    assert rig[3].post("/admin/policy/approve", json={"hash": "x"}).status_code in (404, 405)


def test_invalid_file_is_reported_not_applied(rig):
    b, prop, _, c = rig
    prop.write_text("read: {nonsense: 1}")
    asyncio.run(apply_policy(b))
    out = c.get("/admin/policy").json()
    assert out["invalid"]["why"] and b.policy().decide("octo/mine", "standing").allowed
    assert c.get("/admin/status").json()["policy_invalid"]


def test_stop_kills_tokens_blocks_serving_and_survives_restart(rig, tmp_path):
    from terracotta_general.credential import serve_credential
    b, _, fake, c = rig
    b.auth = None
    b.app = b.standing._app
    asyncio.run(b.grants.grant_read("octo/other", "1h", "t"))
    out = c.post("/admin/stop").json()
    assert out == {"revoked": 1, "suspended": 1, "errors": []}
    assert fake.suspended == {1} and not b.standing.repos() and not b.store.active()
    assert all(v["revoked"] or v["inst"] in fake.suspended for v in fake.tokens.values())
    assert asyncio.run(serve_credential(b, "github.com", "octo/mine", "", "sa"))[0] == 503
    assert c.post("/admin/grant", json={"repo": "octo/third", "level": "read"}).status_code == 409
    assert c.get("/admin/status").json()["stopped"] is True
    assert Lifecycle(str(tmp_path / "s.json"), str(tmp_path / "p.yaml")).stopped  # persisted
    assert c.post("/admin/stop").json()["errors"] == []  # repeatable

    assert c.post("/admin/resume").status_code == 200
    assert not fake.suspended and b.standing.token_for("octo/mine")
    assert asyncio.run(serve_credential(b, "github.com", "octo/mine", "", "sa"))[0] == 200


def test_failed_resume_stays_stopped(rig):
    b, _, _, c = rig
    b.app = b.standing._app
    c.post("/admin/stop")
    b.app._http = httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(500)))
    r = c.post("/admin/resume")
    assert r.status_code == 502 and b.life.stopped


def test_check_reports_branch_protection_and_revokes_its_probe_token(rig):
    b, _, fake, c = rig
    b.app = b.standing._app
    fake.protected.add("octo/mine")
    before = set(fake.tokens)
    assert c.get("/admin/check", params={"repo": "octo/mine"}).json()["protection"] == "main is protected"
    assert c.get("/admin/check", params={"repo": "octo/other"}).json()["protection"] == "main is NOT protected"
    probes = [v for t, v in fake.tokens.items() if t not in before]
    assert len(probes) == 2 and all(v["revoked"] and v["repos"] and v["perms"] == {"contents": "read", "metadata": "read"} for v in probes)
    assert c.get("/admin/check", params={"repo": "stranger/x"}).json()["protection"] == "unknown: repo is not in policy"
    b.app = None
    assert c.get("/admin/check", params={"repo": "octo/mine"}).json()["protection"].startswith("unknown")
