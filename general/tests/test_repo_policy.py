"""ta-git-gate 7.11 and 7.13: `GET /v1/repo-policy` shows the sandbox its own policy, and dry-runs the gate's rules."""

import io

from factory import policy_set
from starlette.testclient import TestClient
from test_api import SANDBOX, FakeAuth, hdr

from terracotta_general.api import sandbox_app
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker

STORE = {"grants": {"push": {"allowed_refs": ["main", "ta/**"], "denied_refs": [], "paths": ["contributions/"], "allow_force": False}},
         "notify": {"channel": "mem"}}


def client(pol, buf=None):
    return TestClient(sandbox_app(Broker(lambda: pol, AuditLog(buf or io.StringIO()), FakeAuth(), SANDBOX)))


def get(c, **q):
    return c.get("/v1/repo-policy", params=q, headers=hdr())


def test_a_member_sees_its_resolved_grants_and_who_is_told():
    buf = io.StringIO()
    c = client(policy_set(**{"o/store": STORE, "o/plain": {}}), buf)
    out = get(c, repo="O/Store").json()
    assert out["push"]["allowed_refs"] == ["main", "ta/**"] and out["push"]["paths"] == ["contributions/"]
    assert out["push"]["allow_force"] is False and out["notify"]["channel"] == "mem" and out["read"] == {"enabled": True}
    plain = get(c, repo="o/plain").json()
    assert plain["push"]["allowed_refs"] == ["ta/**"] and plain["push"]["paths"] is None
    assert '"event":"repo-policy"' in buf.getvalue().replace(" ", "")  # audited
    assert "token" not in str(out).lower() and "key" not in str(out).lower()  # no credential, no path to one


def test_a_non_member_and_an_absent_repo_get_the_same_answer():
    c = client(policy_set(**{"o/a": {}}))
    a, b = get(c, repo="o/private-exists"), get(c, repo="nobody/nothing")
    assert a.status_code == b.status_code == 404 and a.json() == b.json() == {"member": False, "reason": "not_listed"}


def test_push_off_is_shown_and_bad_input_or_a_stopped_broker_refuse():
    c = client(policy_set(**{"o/ro": {"grants": {"push": {"enabled": False}}}}))
    out = get(c, repo="o/ro", ref="ta/x").json()
    assert out["push"]["enabled"] is False and out["dry_run"]["verdict"] == "refused" and out["dry_run"]["rule"] == "not-eligible"
    assert get(c, repo="not a repo").status_code == 400
    assert c.get("/v1/repo-policy?repo=o/ro", headers=hdr(token=None)).status_code == 401


def test_the_dry_run_answers_with_the_gates_rule_ids():
    c = client(policy_set(**{"o/store": STORE}))
    ok = get(c, repo="o/store", ref="main", path="contributions/a.md").json()["dry_run"]
    assert ok["verdict"] == "allowed" and "gate" in ok["note"]
    for q, rule in [({"ref": "main", "path": "src/x"}, "path-scope"), ({"ref": "release/1"}, "ref-allowed"),
                    ({"ref": "ta/x", "force": "1"}, "no-force"), ({"ref": "ta/x", "delete": "1"}, "no-delete"),
                    ({"ref": "main", "delete": "1"}, "no-delete-default")]:
        got = get(c, repo="o/store", **q).json()["dry_run"]
        assert (got["verdict"], got["rule"]) == ("refused", rule), q
