"""Threat-model invariants (ta-threat-model design) that the broker can check by itself.

Each test names its invariant. Invariants about the sandbox, egress and the runtime are checked
elsewhere: I1 and I2 in tests/integration (workspace disk and env, no admin route), I6 and I7 in
the homelab deployment.
"""

import asyncio
import json
import pathlib
import re

import pytest
from rig import H, make_rig
from starlette.testclient import TestClient

from terracotta_general.api import admin_app, sandbox_app
from terracotta_general.audit import AuditError
from terracotta_general.broker import Broker
from terracotta_general.github import GitHubError, Token

SRC = pathlib.Path(__file__).parents[1] / "src" / "terracotta_general"


@pytest.fixture
def rig(tmp_path):
    r = make_rig(tmp_path, **{"octo/mine": {}})
    return r.broker, r.fake, r.buf, tmp_path, r


def test_I2_sandbox_api_has_no_way_to_start_approve_or_extend_a_grant(rig):
    b = rig[0]
    paths = {r.path for r in sandbox_app(b).routes}
    # the sandbox may ask for a credential, announce a PR, read its status, its own repo policy or the approved tool list (the /s/v1 routes answer only the gate identity) (read-only policy data), never approve anything (no approvals exist)
    assert paths == {"/healthz", "/v1/credential", "/v1/notify", "/v1/pr-status", "/v1/repo-policy", "/s/v1/policy", "/s/v1/report", "/v1/workspace-tools", "/v1/status", "/c/v1/pending", "/c/v1/push-eligible", "/v1/push-eligible"}
    c = TestClient(sandbox_app(b))
    for p in ("/admin/grant", "/admin/stop", "/v1/grant", "/v1/approve"):
        assert c.post(p, headers=H, json={"repo": "octo/other", "hash": "x"}).status_code == 404


def test_I2_no_admin_route_is_reachable_by_a_sandbox_credential_name(rig):
    b = rig[0]
    # the admin surface is a separate app on a unix socket; nothing in it is on the sandbox app
    assert not ({r.path for r in admin_app(b).routes} & {r.path for r in sandbox_app(b).routes})


def test_I4_sandbox_read_is_exactly_the_members(rig):
    b, fake, *_ = rig
    c = TestClient(sandbox_app(b))

    def ok(repo):
        return c.post("/v1/credential", headers=H, json={"host": "github.com", "path": repo}).status_code == 200
    assert ok("octo/mine") and not ok("octo/other") and not ok("octo/third") and not ok("stranger/x")
    live = [t for t in fake.tokens.values() if not t["revoked"]]
    assert all(t["repos"] == ["mine"] for t in live)  # nothing broader than the member is alive


def test_I5_a_token_broader_than_requested_is_revoked_and_refused(rig):
    b, fake, *_ = rig
    fake.broaden = True
    with pytest.raises(GitHubError, match="too-broad"):
        asyncio.run(b.app.installation_token(1, ["mine"], {"contents": "read"}))
    assert all(v["revoked"] for v in fake.tokens.values())  # the broad one is dead
    assert asyncio.run(b.reads.token_for("octo/mine")) is None  # and the broker serves nothing from it


def test_I8_policy_applies_on_a_valid_tree_and_forbidden_tokens_die(rig):
    from terracotta_general.api import apply_policy
    b, _, _, _, r = rig
    assert asyncio.run(b.reads.token_for("octo/mine"))
    (r.tree / "brokers" / "git.yaml").write_text("schema: 1\nkind: GitBroker\nread: {nonsense: 1}\n")
    asyncio.run(apply_policy(b))
    assert b.policy().decide_read("octo/mine").allowed  # an invalid tree changes nothing
    r.write(None, **{"octo/third": {}})
    asyncio.run(apply_policy(b))
    assert not b.reads.repos() and not b.policy().decide_read("octo/mine").allowed


def test_I9_secrets_never_reach_logs_or_reprs(rig):
    b, fake, buf, *_ = rig
    c = TestClient(sandbox_app(b))
    r = c.post("/v1/credential", headers=H, json={"host": "github.com", "path": "octo/mine"})
    secret = r.json()["password"]
    assert not any(t in buf.getvalue() for t in fake.tokens)
    assert secret not in repr(Token(secret, 0.0, frozenset())) and secret not in str(Token(secret, 0.0, frozenset()))
    for bad in (secret, "ghs_" + "a" * 36, "-----BEGIN PRIVATE KEY-----", "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0.sig"):
        with pytest.raises(AuditError):
            b.audit.write("served", reason=bad)
    # and no module logs: the only writer of operational output is the audit log
    for f in SRC.glob("*.py"):
        text = f.read_text()
        assert not re.search(r"\blogging\b|\bprint\(", text) or f.name in ("cli.py", "sshshell.py"), f.name


def test_I10_nothing_that_grants_access_is_written_to_disk(rig):
    b, _, _, tmp, _ = rig
    assert asyncio.run(b.reads.token_for("octo/mine"))
    b.life.set_stopped(True)
    on_disk = json.loads((tmp / "s.json").read_text())
    assert set(on_disk) == {"stopped", "suspended"}  # the stop flag and the suspended installations, nothing else
    fresh = Broker(lambda: b.life.policy(), b.audit, b.auth, "sa")
    assert fresh.reads is None  # a restarted broker starts with no tokens (the ledger revokes what a crash left)
    assert "ghs_" not in (tmp / "s.json").read_text()


def test_only_github_py_talks_to_the_mutation_endpoints():
    """I5, structurally: mint, revoke and suspend requests, and the App JWT, live in github.py alone."""
    forbidden = ("access_tokens", "installation/token", "/suspended", "import jwt", "from jwt",
                 "token/scoped", "/login/device", "login/oauth", "/applications/")
    for f in SRC.glob("*.py"):
        if f.name == "github.py":
            continue
        text = f.read_text()
        assert not [w for w in forbidden if w in text], f"{f.name} must go through github.App"
