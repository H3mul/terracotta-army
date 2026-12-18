"""ta-policy-tree 2.6 / S2: the engine runs from a release source as well as from a file."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import httpx
import pytest
from factory import policy_set
from test_policy_source import Fake, build, repo_text

from terracotta_general.audit import AuditLog
from terracotta_general.config import Settings
from terracotta_general.gate.daemon import GateSettings
from terracotta_general.lifecycle import Lifecycle, digest
from terracotta_general.policy_tree.fetch import release_getter
from terracotta_general.policy_tree.source import PolicySource


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_the_set_answers_the_shared_surface_and_digests_by_content():
    tree = policy_set({"grants": {"push": {"limits": {"per_day": 7}, "ci_read": True}}}, **{"o/a": {"grants": {"push": {"limits": {"per_repo_per_day": 3}}}}})
    assert (tree.per_day, tree.ci_read_any(), tree.ci_read("o/a"), tree.per_repo_per_day("o/a")) == (7, True, True, 3)
    assert tree.gate("o/a").allowed_refs and tree.version() is None
    assert digest(tree) == digest(tree) and digest(tree) != digest(policy_set())


def test_ci_read_any_follows_a_repo_override():
    assert policy_set(**{"o/a": {"grants": {"push": {"ci_read": True}}}}).ci_read_any()
    assert not policy_set(**{"o/a": {}}).ci_read_any()


def source(tmp: Path, fake: Fake) -> PolicySource:
    s = PolicySource(fake, tmp / "pol", engine="9.0.0")
    return s


def test_lifecycle_from_a_source_denies_all_until_a_release_applies_then_follows_it(tmp_path):
    fake = Fake()
    src = source(tmp_path, fake)
    life = Lifecycle(str(tmp_path / "state.json"), "", source=src)
    assert life.policy().decide_read("o/a").allowed is False and life.invalid  # nothing good yet
    fake.add("20261208.1", build(tmp_path, "20261208.1", {"a.yaml": repo_text("o/a")}))
    run(src.poll_once())
    old = life.reload()
    assert old is not None and life.pending and life.invalid is None
    assert life.policy().version() == "20261208.1" and life.policy().gate_eligible("o/a").allowed
    assert life.reload() is None  # same release, nothing to do


def test_a_restart_keeps_the_last_good_release_and_a_refused_one_is_reported(tmp_path):
    fake = Fake()
    src = source(tmp_path, fake)
    fake.add("20261208.1", build(tmp_path, "20261208.1", {"a.yaml": repo_text("o/a")}))
    run(src.poll_once())
    life = Lifecycle(str(tmp_path / "state.json"), "", source=source(tmp_path, Fake()))
    assert life.policy().version() == "20261208.1"  # from the state volume, GitHub never asked
    fake.add("20261208.2", build(tmp_path, "20261208.2", commit="b" * 40))  # not on main
    life2 = Lifecycle(str(tmp_path / "state2.json"), "", source=src)
    run(src.poll_once())
    life2.reload()
    assert life2.policy().version() == "20261208.1" and life2.invalid and "refused" in life2.invalid[1]


def test_audit_records_carry_the_policy_version():
    out = io.StringIO()
    log = AuditLog(out)
    log.write("start")
    log.version = lambda: "20261208.1"
    log.write("served", repo="o/a")
    first, second = (json.loads(x) for x in out.getvalue().splitlines())
    assert "version" not in first and second["version"] == "20261208.1"


def test_settings_from_env_select_the_source():
    env = {"TG_SANDBOX_IDENTITY": "x", "TG_GITHUB_APP_READER_KEY_PATH": "/k", "TG_POLICY_SOURCE": "release", "TG_POLICY_REPO": "o/ta-policy", "TG_POLICY_PIN": "20261208.1"}
    s = Settings.from_env(env)
    assert s.policy_source and s.policy_repo == "o/ta-policy" and s.policy_pin == "20261208.1"
    with pytest.raises(SystemExit, match="TG_POLICY_REPO"):
        Settings.from_env({k: v for k, v in env.items() if k != "TG_POLICY_REPO"})
    with pytest.raises(SystemExit, match="TG_POLICY_PATH"):
        Settings.from_env({k: v for k, v in env.items() if k != "TG_POLICY_SOURCE"})
    gate = {"TG_SANDBOX_IDENTITY": "x", "TG_GITHUB_APP_PUSHER_KEY_PATH": "/k"}
    g = GateSettings.from_env({**gate, "TG_BROKER": "http://broker:8080"})   # the gate follows the broker: no policy path, repo or pin of its own
    assert g.broker == "http://broker:8080" and not hasattr(g, "policy_pin")
    with pytest.raises(SystemExit, match="TG_POLICY_PATH"):
        GateSettings.from_env(gate)


def test_the_release_getter_sends_the_token_to_github_and_not_to_the_storage_redirect():
    seen: list[tuple[str, str | None]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((str(req.url), req.headers.get("authorization")))
        if req.url.host == "api.example":
            return httpx.Response(302, headers={"location": "https://storage.example/blob?sig=1"})
        return httpx.Response(200, content=b"bytes")

    class FakeApp:
        async def installation_for_repo(self, repo):
            return 1

        async def installation_token(self, inst, repos, perms):
            assert repos == ["ta-policy"] and perms == {"contents": "read"}
            from terracotta_general.github import Token
            return Token("tok", 10_000.0, frozenset(repos))

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            get = release_getter(FakeApp(), "o/ta-policy", c, "https://api.example", clock=lambda: 0.0)  # type: ignore[arg-type]
            return await get("/repos/o/ta-policy/releases/assets/1", {"Accept": "application/octet-stream"})

    r = run(go())
    assert r.content == b"bytes"
    assert seen[0][1] == "Bearer tok" and seen[1] == ("https://storage.example/blob?sig=1", None)


def test_the_gate_with_no_release_serves_no_repo_and_then_follows_the_release(tmp_path):
    from terracotta_general.gate.daemon import SourcePolicy

    fake = Fake()
    pol = SourcePolicy(source(tmp_path, fake))
    assert not pol().gate_eligible("o/a").allowed
    fake.add("20261208.1", build(tmp_path, "20261208.1", {"a.yaml": repo_text("o/a")}))
    run(pol.source.poll_once())
    assert pol().gate_eligible("o/a").allowed and pol().version() == "20261208.1" and pol().gate("o/a").allowed_refs == ("ta/**",)
