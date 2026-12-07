import asyncio
import functools
import io
import json

import pytest
from fake_github import FakeGitHub, new_keypair

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, OperatorClient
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
    def __init__(self, tmp_path, approvers=("octo",), policy=POLICY, policy_repo=""):
        self.policy = policy
        self.clk, self.buf = Clock(), io.StringIO()
        self.fake = FakeGitHub(PUB, {1: ("octo", ["a", "b", "ta-policy"])}, clock=self.clk)
        self.fake.files["octo/ta-policy"] = {"deploy/broker.yaml": POLICY_FILE}
        self.fake.users[TOKEN] = {"revoked": False, "login": "octo", "oauth": True}  # the operator's own gh token
        self.audit, self.stopped = AuditLog(self.buf), False
        app = App(self.fake.client_id, PRIV, self.fake.client())
        self.pushes = PushGrants(app, lambda: self.policy, self.audit, Ledger(str(tmp_path / "p.json"), app, self.audit),
                                 paused=lambda: self.stopped, clock=self.clk)
        self.h = Hardens(OperatorClient(self.fake.client()), self.pushes, lambda: self.policy, self.audit,
                         paused=lambda: self.stopped, approvers=approvers,
                         policy_repo=policy_repo, policy_file="deploy/broker.yaml")

    async def apply(self, repo="octo/a"):
        out = await self.h.apply_token(repo if isinstance(repo, list) else [repo], TOKEN)
        return out

    def live(self):
        return [t for t, v in {**self.fake.tokens, **self.fake.users}.items() if not v["revoked"] and t != TOKEN]


@sync
async def test_dry_run_shows_what_would_change_without_a_token(tmp_path):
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
    st = await r.apply()
    assert st["state"] == "done" and st["results"]["octo/a"].startswith("hardened")
    assert [x["name"] for x in r.fake.rulesets["octo/a"]] == ["ta-confinement", "ta-confinement-tags"]
    assert r.live() == [] and not r.fake.devices  # nothing minted, no device flow
    assert (await r.pushes.token_for("octo/a", "s"))[0]
    assert TOKEN not in r.buf.getvalue() and TOKEN not in json.dumps(st) and TOKEN not in json.dumps(r.h.feed())
    assert r.fake.users[TOKEN]["revoked"] is False  # the operator's own login is never revoked


@sync
async def test_apply_twice_updates_in_place(tmp_path):
    r = Rig(tmp_path)
    await r.apply()
    ids = [x["id"] for x in r.fake.rulesets["octo/a"]]
    st = await r.apply()
    assert st["results"]["octo/a"].startswith("hardened") and [x["id"] for x in r.fake.rulesets["octo/a"]] == ids


@sync
async def test_someone_elses_token_is_refused(tmp_path):
    r = Rig(tmp_path, approvers=("someone-else",))
    with pytest.raises(PermissionError, match="not an operator"):
        await r.apply()
    assert r.fake.rulesets.get("octo/a", []) == []


@sync
async def test_ci_exposure_is_reported_not_fixed(tmp_path):
    r = Rig(tmp_path)
    r.fake.workflows["octo/a"] = {"w.yml": "on: push\njobs: {a: {runs-on: x, steps: [{run: 'echo ${{ secrets.NPM }}'}]}}"}
    st = await r.apply()
    assert st["state"] == "done" and st["results"]["octo/a"].startswith("applied, still not eligible: ci-exposed")


@sync
async def test_stop_and_limits(tmp_path):
    r = Rig(tmp_path)
    r.stopped = True
    with pytest.raises(PermissionError):
        await r.apply()
    r.stopped = False
    with pytest.raises(PermissionError):
        await r.apply([f"octo/r{i}" for i in range(21)])
    with pytest.raises(PermissionError):
        await r.apply([])


@sync
async def test_installed_repos_lists_the_pusher_installation(tmp_path):
    r = Rig(tmp_path)
    assert await r.pushes.installed_repos() == ["octo/a", "octo/b", "octo/ta-policy"] and r.live() == []


@sync
async def test_the_pusher_is_added_once_the_rulesets_confine(tmp_path):
    r = Rig(tmp_path)
    r.fake.hidden["pusher"].add("octo/a")
    assert await r.pushes.covers("octo/a") is False
    st = await r.apply()
    assert st["state"] == "done" and r.fake.puts == [("pusher", "octo/a")]
    assert (await r.pushes.token_for("octo/a", "s"))[0]


@sync
async def test_installs_already_present_are_not_repeated(tmp_path):
    r = Rig(tmp_path)
    st = await r.apply()
    assert st["results"]["octo/a"].startswith("hardened") and r.fake.puts == []


@sync
async def test_a_refused_install_still_hardens_and_says_what_is_left(tmp_path):
    r = Rig(tmp_path)
    r.fake.hidden["pusher"].add("octo/a")
    r.fake.put_status = 403
    st = await r.apply()
    assert st["state"] == "done" and "GitHub refused (HTTP 403), add octo/a yourself" in st["results"]["octo/a"]
    assert len(r.fake.rulesets["octo/a"]) == 2 and '"install-refused"' in r.buf.getvalue()


@sync
async def test_apps_are_not_installed_when_the_rulesets_do_not_confine(tmp_path, monkeypatch):
    r = Rig(tmp_path)
    r.fake.hidden["pusher"].add("octo/a")
    r.fake.hide_bypass = False
    from terracotta_general import ruleset
    monkeypatch.setattr(ruleset, "confined", lambda *a, **k: "bypass for an App")
    st = await r.apply()
    assert "rulesets are not confined" in st["results"]["octo/a"] and ("pusher", "octo/a") not in r.fake.puts


@sync
async def test_bulk_results_and_one_policy_pr(tmp_path):
    r = Rig(tmp_path, policy=Policy.load(POLICY_FILE), policy_repo="octo/ta-policy")
    st = await r.apply(["octo/a", "octo/b"])
    assert st["state"] == "done" and st["reason"].startswith("2 of 2 repo-onboarded; policy PR: ")
    assert set(st["results"]) == {"octo/a", "octo/b"} and all(v.startswith("hardened") for v in st["results"].values())
    assert len(r.fake.rulesets["octo/a"]) == 2 and len(r.fake.rulesets["octo/b"]) == 2
    [c] = r.fake.commits  # ONE policy commit and ONE pull request for the batch
    assert c["branch"].startswith("repo-onboard/bulk-") and "- octo/old  # kept" in c["text"]
    assert "- octo/a\n" in c["text"] and "- octo/b\n" in c["text"] and c["sha"] == "f" * 40
    assert [p["repo"] for p in r.fake.pulls] == ["octo/ta-policy"] and st["pr"].endswith("/octo/ta-policy/pull/1")
    assert next(n["text"] for n in r.h.feed()).startswith("Repo-onboarded for agent pushes: octo/a, octo/b.")


@sync
async def test_one_failing_repo_does_not_stop_the_rest(tmp_path):
    r = Rig(tmp_path, policy=Policy.load(POLICY_FILE), policy_repo="octo/ta-policy")
    st = await r.apply(["octo/a", "octo/nope"])
    assert st["state"] == "done" and st["reason"].startswith("1 of 2 repo-onboarded")
    assert st["results"]["octo/a"].startswith("hardened") and st["results"]["octo/nope"].startswith("failed:")
    assert "octo/nope" not in r.fake.commits[0]["text"] and "octo/a" in r.fake.commits[0]["text"]


@sync
async def test_policy_pr_skips_repos_already_allowed_and_critical_ones(tmp_path):
    pol = Policy.load("critical: ['octo/b']\nwrite: {push: {allow: ['octo/a', 'octo/b', 'octo/c', 'octo/d', 'octo/e', 'octo/frozen', 'octo/nopush', 'octo/nowrite', 'octo/crit', 'octo/secret', 'octo/zzz', 'octo/x', 'octo/ok', 'octo/app']}}")
    r = Rig(tmp_path, policy=pol, policy_repo="octo/ta-policy")
    st = await r.apply(["octo/a", "octo/b"])
    assert r.fake.commits == [] and "no policy change needed" in st["reason"]
    assert "octo/a already allowed" in st["reason"] and "critical" in st["reason"]


@sync
async def test_uneditable_policy_file_gives_the_line_to_add(tmp_path):
    r = Rig(tmp_path, policy=Policy.load(POLICY_FILE), policy_repo="octo/ta-policy")
    r.fake.files["octo/ta-policy"]["deploy/broker.yaml"] = "read: {}\n"
    st = await r.apply(["octo/a"])
    assert st["state"] == "done" and "no editable write.push.allow list; add octo/a" in st["reason"]
    assert r.fake.commits == [] and r.fake.pulls == []


@sync
async def test_the_policy_pr_runs_on_the_operators_token_never_a_minted_one(tmp_path):
    r = Rig(tmp_path, policy=Policy.load(POLICY_FILE), policy_repo="octo/ta-policy")
    await r.apply(["octo/a"])
    assert [v for v in r.fake.tokens.values() if v["repos"] == ["ta-policy"]] == []  # D22b: the Pusher never edits broker.yaml
    assert r.live() == []
