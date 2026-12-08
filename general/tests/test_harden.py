import asyncio
import functools
import io

from fake_github import FakeGitHub, new_keypair

from terracotta_general.audit import AuditLog
from terracotta_general.github import App
from terracotta_general.harden import Hardens
from terracotta_general.ledger import Ledger
from terracotta_general.policy import Policy
from terracotta_general.pushes import PushGrants

PRIV, PUB = new_keypair()
POLICY_FILE = "# the broker's policy\nwrite:\n  push:\n    allow:\n      - octo/old  # kept\n    max_concurrent: 4\n"
POLICY = Policy.load("write: {push: {allow: ['octo/a', 'octo/b', 'octo/c', 'octo/d', 'octo/e', 'octo/frozen', 'octo/nopush', 'octo/nowrite', 'octo/crit', 'octo/secret', 'octo/zzz', 'octo/x', 'octo/ok', 'octo/app']}}")


def sync(f):
    @functools.wraps(f)
    def run(*a, **k):
        return asyncio.run(f(*a, **k))
    return run


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


TOKEN = "gho_" + "a" * 36


class Rig:
    def __init__(self, tmp_path, policy=POLICY):
        self.policy = policy
        self.clk, self.buf = Clock(), io.StringIO()
        self.fake = FakeGitHub(PUB, {1: ("octo", ["a", "b", "ta-policy"])}, clock=self.clk)
        self.audit = AuditLog(self.buf)
        app = App(self.fake.client_id, PRIV, self.fake.client())
        self.pushes = PushGrants(app, lambda: self.policy, self.audit, Ledger(str(tmp_path / "p.json"), app, self.audit),
                                 clock=self.clk)
        self.h = Hardens(self.pushes, lambda: self.policy)


@sync
async def test_dry_run_shows_what_would_change_without_a_token(tmp_path):
    r = Rig(tmp_path)
    r.fake.branches["octo/a"] = ["main", "release/1"]
    out = await r.h.dry_run("octo/a")
    assert out["eligible"] and "no active ruleset" in out["confined"]
    assert out["will_write"] == ["ta-confinement", "ta-confinement-tags"] and out["branches"] == ["release/1"]
    assert r.fake.rulesets["octo/a"] == []


@sync
async def test_check_of_a_gate_repo_says_so_and_writes_no_rulesets(tmp_path):
    """ta-git-gate 3.2: a gate repo has no rulesets to check; the gate enforces the namespace."""
    r = Rig(tmp_path, Policy.load("write: {push: {gate: ['octo/b']}}"))
    out = await r.h.dry_run("octo/b")
    assert out["kind"] == "gate" and out["eligible"] and out["confined"] is None
    assert out["will_write"] == [] and out["pusher_installed"]
    assert r.fake.rulesets["octo/b"] == []


@sync
async def test_the_broker_has_no_onboarding_writer(tmp_path):
    """A14: onboarding is ta-policy/tools/repo_onboard.py; the broker only checks."""
    r = Rig(tmp_path)
    assert not [n for n in dir(r.h) if "apply" in n or "token" in n]
    await r.h.dry_run("octo/a")
    assert r.fake.rulesets["octo/a"] == []
