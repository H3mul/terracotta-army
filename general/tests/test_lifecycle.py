import asyncio
import json

import httpx
import pytest
from factory import policy_set, write_tree
from rig import make_rig
from starlette.testclient import TestClient

from terracotta_general.api import admin_app, apply_policy
from terracotta_general.lifecycle import Lifecycle, digest

V1 = {"grants": {"read": {"enabled": True}}}
MINE, OTHER = {"octo/mine": {}}, {"octo/mine": {}, "octo/other": {}}


def readable(life, repo):
    return life.policy().decide_read(repo).allowed


def test_digest_ignores_formatting_not_content():
    assert digest(policy_set(**MINE)) == digest(policy_set(**MINE))
    assert digest(policy_set(**MINE)) != digest(policy_set(**OTHER))


def test_fresh_broker_denies_everything_until_a_valid_tree_is_read(tmp_path):
    life = Lifecycle(str(tmp_path / "s.json"), str(tmp_path / "gone"))
    assert life.invalid and not readable(life, "octo/mine")
    write_tree(tmp_path / "gone", None, **MINE)
    assert life.reload() is not None and readable(life, "octo/mine") and life.invalid is None


def test_reformat_is_a_noop_and_a_change_applies(tmp_path):
    tree = write_tree(tmp_path / "p", None, **MINE)
    life = Lifecycle(str(tmp_path / "s.json"), str(tree))
    assert readable(life, "octo/mine") and not readable(life, "octo/other")
    f = tree / "repos" / "octo-mine.yaml"
    f.write_text("# a comment\n" + f.read_text())
    assert life.reload() is None  # same parsed policy
    write_tree(tree, None, **OTHER)
    assert life.reload() is not None and readable(life, "octo/other")


def test_invalid_tree_keeps_last_good_until_a_good_one_arrives(tmp_path):
    tree = write_tree(tmp_path / "p", None, **MINE)
    life = Lifecycle(str(tmp_path / "s.json"), str(tree))
    (tree / "repos" / "bad.yaml").write_text("schema: 1\nkind: GitRepo\nmetadata: {name: bad}\nrepo: github.com/octo/x\nnonsense: 1\n")
    assert life.reload() is None and life.invalid and readable(life, "octo/mine")
    (tree / "repos" / "bad.yaml").unlink()
    life.reload()
    assert life.invalid is None


def test_corrupt_state_is_not_silently_reset(tmp_path):
    (tmp_path / "s.json").write_text("{not json")
    with pytest.raises(SystemExit):
        Lifecycle(str(tmp_path / "s.json"), str(tmp_path / "p"))


def test_the_state_file_keeps_the_stop_flag_and_suspended_installations_only(tmp_path):
    state = tmp_path / "s.json"
    state.write_text(json.dumps({"policy": "an older release's saved text", "stopped": True, "suspended": [7]}))
    life = Lifecycle(str(state), str(write_tree(tmp_path / "p", None, **MINE)))
    assert life.stopped and life.suspended == [7] and readable(life, "octo/mine")
    life.set_stopped(False)
    assert set(json.loads(state.read_text())) == {"stopped", "suspended"}


@pytest.fixture
def rig(tmp_path):
    r = make_rig(tmp_path, **MINE)
    return r, TestClient(admin_app(r.broker))


def mint(r, repo):
    return asyncio.run(r.broker.reads.token_for(repo))


def test_a_changed_tree_applies_and_revokes_the_tokens_it_forbids(rig):
    r, c = rig
    b = r.broker
    assert mint(r, "octo/mine") and mint(r, "octo/mine")
    before = c.get("/admin/policy").json()["active"]
    r.write(None, **{"octo/other": {}})  # octo/mine is no longer a member
    assert asyncio.run(apply_policy(b)) is True
    assert c.get("/admin/policy").json()["active"] != before
    assert b.reads.repos() == [] and mint(r, "octo/mine") is None and mint(r, "octo/other")
    assert asyncio.run(apply_policy(b)) is False  # nothing changed, nothing to do
    assert all(v["revoked"] for t, v in r.fake.tokens.items() if v["repos"] == ["mine"])


def test_there_is_no_approve_route(rig):
    assert rig[1].post("/admin/policy/approve", json={"hash": "x"}).status_code in (404, 405)
    assert rig[1].post("/admin/grant", json={"repo": "octo/other", "level": "read"}).status_code in (404, 405)


def test_invalid_tree_is_reported_not_applied(rig):
    r, c = rig
    (r.tree / "brokers" / "git.yaml").write_text("schema: 1\nkind: GitBroker\nnonsense: 1\n")
    asyncio.run(apply_policy(r.broker))
    out = c.get("/admin/policy").json()
    assert out["invalid"]["why"] and r.broker.policy().decide_read("octo/mine").allowed
    assert c.get("/admin/status").json()["policy_invalid"]


def test_stop_kills_tokens_blocks_serving_and_survives_restart(rig, tmp_path):
    from terracotta_general.credential import serve_credential
    r, c = rig
    b = r.broker
    assert mint(r, "octo/mine")
    out = c.post("/admin/stop").json()
    assert out == {"revoked": 1, "suspended": 1, "errors": []}
    assert r.fake.suspended == {1} and not b.reads.repos()
    assert all(v["revoked"] or v["inst"] in r.fake.suspended for v in r.fake.tokens.values())
    assert asyncio.run(serve_credential(b, "github.com", "octo/mine", "", "sa"))[0] == 503
    assert c.get("/admin/status").json()["stopped"] is True
    assert Lifecycle(str(tmp_path / "s.json"), str(r.tree)).stopped  # persisted
    assert c.post("/admin/stop").json()["errors"] == []  # repeatable

    assert c.post("/admin/resume").status_code == 200
    assert not r.fake.suspended
    assert asyncio.run(serve_credential(b, "github.com", "octo/mine", "", "sa"))[0] == 200


def test_failed_resume_stays_stopped(rig):
    r, c = rig
    c.post("/admin/stop")
    r.broker.app._http = httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(500)))
    resp = c.post("/admin/resume")
    assert resp.status_code == 502 and r.broker.life.stopped
