import asyncio
import functools
import io
import json
import stat

import pytest
from fake_github import FakeGitHub, new_keypair

from terracotta_general import ruleset
from terracotta_general.audit import AuditLog
from terracotta_general.github import App
from terracotta_general.ledger import Ledger
from terracotta_general.policy import Policy
from terracotta_general.pushes import PUSH_PERMS, RECHECK, PushGrants

PRIV, PUB = new_keypair()


def sync(f):
    @functools.wraps(f)
    def run(*a, **k):
        return asyncio.run(f(*a, **k))
    return run

POLICY = Policy.load("""
critical: ["octo/crit"]
write: {push: {allow: ["octo/a", "octo/b", "octo/c", "octo/d", "octo/e", "octo/frozen", "octo/nopush", "octo/nowrite", "octo/crit", "octo/secret", "octo/zzz", "octo/x", "octo/ok", "octo/app"], deny: ["octo/c"], per_repo_per_day: 3, per_day: 4, max_concurrent: 2}}
""")


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


class Rig:
    def __init__(self, tmp_path, policy=POLICY):
        self.clk, self.buf, self.path = Clock(), io.StringIO(), tmp_path / "push-tokens.json"
        self.fake = FakeGitHub(PUB, {1: ("octo", ["a", "b", "c", "crit", "d"])}, clock=self.clk)
        self.audit, self.policy, self.stopped = AuditLog(self.buf), policy, False
        for r in ("a", "b", "crit", "d"):
            self.harden(f"octo/{r}")
        self.make()

    def harden(self, repo):
        self.fake.rulesets[repo] = [{**b, "id": i} for i, b in enumerate(ruleset.build(self.policy.write.push.profile), 1)]

    def make(self):
        app = App(self.fake.client_id, PRIV, self.fake.client(), audit=self.audit)
        self.p = PushGrants(app, lambda: self.policy, self.audit, Ledger(str(self.path), app, self.audit, self.clk),
                            paused=lambda: self.stopped, clock=self.clk)

    def write_tokens(self):
        return [t for t, v in self.fake.tokens.items() if not v["revoked"] and v["perms"].get("contents") == "write"]

    def events(self):
        return [json.loads(x) for x in self.buf.getvalue().splitlines()]


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


@sync
async def test_ci_read_adds_read_only_ci_permissions_when_the_policy_says_so(tmp_path):
    from terracotta_general.policy import Policy
    from terracotta_general.pushes import CI_READ
    r = Rig(tmp_path)
    r.policy = Policy.load("write: {push: {allow: ['octo/a', 'octo/b', 'octo/c', 'octo/d', 'octo/e', 'octo/frozen', 'octo/nopush', 'octo/nowrite', 'octo/crit', 'octo/secret', 'octo/zzz', 'octo/x', 'octo/ok', 'octo/app'], ci_read: true}}")
    tok, _ = await r.p.token_for("octo/a", "sandbox")
    assert r.fake.tokens[tok.value]["perms"] == {**PUSH_PERMS, **CI_READ}
    assert all(v == "read" for v in CI_READ.values())  # never a write on checks, actions or statuses


@sync
async def test_mints_a_narrow_token_for_a_confined_repo(rig):
    tok, why = await rig.p.token_for("octo/a", "sandbox")
    assert tok and not why
    live = rig.fake.tokens[tok.value]
    assert live["repos"] == ["a"] and live["perms"] == PUSH_PERMS  # no workflows, no administration
    assert stat.S_IMODE(rig.path.stat().st_mode) == 0o600 and tok.value in rig.path.read_text()
    assert any(e["event"] == "grant" and e["level"] == "push" for e in rig.events())
    assert "Push access to octo/a" in rig.p.feed()[-1]["text"]


@sync
async def test_same_token_is_served_until_the_recheck_is_due(rig):
    t1, _ = await rig.p.token_for("octo/a", "s")
    t2, _ = await rig.p.token_for("octo/a", "s")
    assert t1.value == t2.value and len(rig.write_tokens()) == 1


@sync
async def test_unconfined_repo_gets_no_write_token_and_one_notice(rig):
    rig.fake.rulesets["octo/a"] = []
    tok, why = await rig.p.token_for("octo/a", "s")
    assert tok is None and "no active ruleset" in why
    assert rig.write_tokens() == []  # only a read-only look was ever minted
    await rig.p.token_for("octo/a", "s")
    notes = [n for n in rig.p.feed() if n["id"] == "nc-octo/a"]
    assert len(notes) == 1 and "scripts/repo-onboard.sh octo/a" in notes[0]["text"]
    assert any(e["event"] == "denied" and e["level"] == "push" for e in rig.events())


@sync
async def test_notice_clears_once_the_repo_is_hardened(rig):
    rig.fake.rulesets["octo/a"] = []
    await rig.p.token_for("octo/a", "s")
    rig.harden("octo/a")
    tok, _ = await rig.p.token_for("octo/a", "s")
    assert tok and all(n["id"] != "nc-octo/a" for n in rig.p.feed())


@pytest.mark.parametrize("repo", ["octo/c", "octo/crit", "other/x"])
@sync
async def test_not_eligible_by_policy_is_silent(rig, repo):
    assert await rig.p.token_for(repo, "s") == (None, "")
    assert rig.write_tokens() == [] and rig.fake.calls == []


@sync
async def test_ci_exposed_repo_is_refused_unless_accepted(rig):
    rig.fake.workflows["octo/a"] = {"w.yml": "on: push\njobs: {a: {runs-on: x, steps: [{run: 'echo ${{ secrets.NPM }}'}]}}"}
    tok, why = await rig.p.token_for("octo/a", "s")
    assert tok is None and why.startswith("ci-exposed")
    rig.policy = Policy.load("write: {push: {allow: ['octo/a', 'octo/b', 'octo/c', 'octo/d', 'octo/e', 'octo/frozen', 'octo/nopush', 'octo/nowrite', 'octo/crit', 'octo/secret', 'octo/zzz', 'octo/x', 'octo/ok', 'octo/app'], accept_ci: ['octo/a']}}")
    assert (await rig.p.token_for("octo/a", "s"))[0]


@sync
async def test_unreadable_rulesets_fail_closed(rig):
    rig.fake.ruleset_status = 403
    tok, why = await rig.p.token_for("octo/a", "s")
    assert tok is None and "cannot verify" in why


@sync
async def test_hidden_bypass_actors_pass_only_for_a_repo_named_in_allow(rig):
    rig.fake.hide_bypass = True
    assert (await rig.p.token_for("octo/a", "s"))[0] is not None
    rig.policy = Policy.load("write: {push: {allow: ['octo/b']}}")
    rig.clk.t += RECHECK + 1
    assert (await rig.p.token_for("octo/a", "s"))[0] is None  # no longer named: no one vouches for the hidden list


@sync
async def test_not_installed_on_the_pusher_app(rig):
    assert "not installed" in (await rig.p.token_for("octo/zzz", "s"))[1]


@sync
async def test_drift_revokes_and_blocks(rig):
    tok, _ = await rig.p.token_for("octo/a", "s")
    rig.fake.rulesets["octo/a"] = []
    rig.clk.t += RECHECK + 1
    again, why = await rig.p.token_for("octo/a", "s")
    assert again is None and "ruleset" in why
    assert rig.fake.tokens[tok.value]["revoked"]
    assert any(e["event"] == "ruleset-drift" for e in rig.events())
    assert any("revoked" in n["text"] for n in rig.p.feed())


@sync
async def test_timer_sweep_catches_drift_without_a_request(rig):
    tok, _ = await rig.p.token_for("octo/a", "s")
    rig.fake.rulesets["octo/a"] = []
    rig.clk.t += RECHECK + 1
    await rig.p.sweep()
    assert rig.fake.tokens[tok.value]["revoked"] and rig.p.status() == []


@sync
async def test_expiry_and_policy_change_drop_tokens(rig):
    tok, _ = await rig.p.token_for("octo/a", "s")
    rig.policy = Policy.load("write: {push: {allow: ['octo/b']}}")
    await rig.p.sweep()
    assert rig.fake.tokens[tok.value]["revoked"]
    tok2, _ = await rig.p.token_for("octo/b", "s")
    rig.clk.t += 3601
    await rig.p.sweep()
    assert rig.fake.tokens[tok2.value]["revoked"] and rig.p.status() == []


@sync
async def test_caps(rig):
    for _ in range(3):  # per_repo_per_day: 3
        tok, _ = await rig.p.token_for("octo/a", "s")
        assert tok
        rig.clk.t += 3601  # expires, so the next call mints again
        await rig.p.sweep()
    assert (await rig.p.token_for("octo/a", "s")) == (None, "daily push limit reached")
    assert (await rig.p.token_for("octo/b", "s"))[0]  # per_day: 4, one left
    assert (await rig.p.token_for("octo/d", "s")) == (None, "daily push limit reached")


@sync
async def test_max_concurrent(rig):
    assert (await rig.p.token_for("octo/a", "s"))[0] and (await rig.p.token_for("octo/b", "s"))[0]
    assert await rig.p.token_for("octo/d", "s") == (None, "too many push tokens in use")


@sync
async def test_stop_blocks_and_revoke_all_revokes(rig):
    tok, _ = await rig.p.token_for("octo/a", "s")
    assert await rig.p.revoke_all() == 1 and rig.fake.tokens[tok.value]["revoked"]
    rig.stopped = True
    assert await rig.p.token_for("octo/a", "s") == (None, "emergency stop")


@sync
async def test_restart_revokes_what_a_crash_left(rig):
    tok, _ = await rig.p.token_for("octo/a", "s")
    rig.make()  # a new process, same disk file
    await rig.p.sweep()
    assert rig.fake.tokens[tok.value]["revoked"] and json.loads(rig.path.read_text()) == {}


@sync
async def test_too_broad_token_is_never_kept(rig):
    rig.fake.broaden = True
    tok, why = await rig.p.token_for("octo/a", "s")
    assert tok is None and "too-broad" in why and rig.write_tokens() == []


@sync
async def test_survey_lists_branches_that_would_be_locked(rig):
    rig.fake.branches["octo/a"] = ["main", "release/1", "ta/x", "gh-pages"]
    s = await rig.p.survey("octo/a")
    assert s["branches"] == ["release/1", "gh-pages"] and s["confined"] is None


def pr(rig, head="ta/feat", title="Add a thing", repo="octo/a", state="open"):
    rig.fake.pulls.append({"repo": repo, "head": head, "base": "main", "title": title, "state": state})
    return len(rig.fake.pulls)


@sync
async def test_pr_notice_is_read_from_github_and_routed_by_project(tmp_path):
    rig = Rig(tmp_path, Policy.load("""
write: {push: {allow: ["octo/a", "octo/b", "octo/c", "octo/d", "octo/e", "octo/frozen", "octo/nopush", "octo/nowrite", "octo/crit", "octo/secret", "octo/zzz", "octo/x", "octo/ok", "octo/app"]}}
notify: {routes: [{repos: ["octo/a"], channel: work-prs}]}
"""))
    n = pr(rig, title="Fix <b>@channel</b> [click](http://evil)")
    assert await rig.p.pr_notice("octo/a", n) == ""
    item = next(x for x in rig.p.feed() if x["id"] == f"pr-octo/a-{n}")
    assert item["channel"] == "work-prs" and f"https://github.com/octo/a/pull/{n}" in item["text"]
    assert not any(c in item["text"].replace("https://github.com/octo/a/pull/1", "") for c in "@<>[]*`")  # no markup, no mentions
    assert await rig.p.pr_notice("octo/a", n) == "" and len([x for x in rig.p.feed() if x["id"].startswith("pr-")]) == 1
    assert next(e for e in rig.events() if e["event"] == "notify")["reason"] == f"pr {n}"
    assert not rig.write_tokens()  # reading a PR never needed a write token


@sync
async def test_pr_without_a_route_goes_to_the_default_channel(rig):
    n = pr(rig)
    assert await rig.p.pr_notice("octo/a", n) == ""
    assert "channel" not in rig.p.feed()[-1]


@sync
async def test_pr_notice_refuses_anything_that_is_not_an_open_namespace_pr(rig):
    assert "not a push-tier" in await rig.p.pr_notice("octo/c", pr(rig, repo="octo/c"))  # denied by policy
    assert "no open pull request" in await rig.p.pr_notice("octo/a", pr(rig, head="main"))
    assert "no open pull request" in await rig.p.pr_notice("octo/a", pr(rig, state="closed"))
    assert "no open pull request" in await rig.p.pr_notice("octo/a", pr(rig, repo="evil/fork"))  # not this repo
    assert "no open pull request" in await rig.p.pr_notice("octo/a", 99)  # does not exist
    assert not [x for x in rig.p.feed() if x["id"].startswith("pr-")]


def ci_rig(tmp_path):
    return Rig(tmp_path, Policy.load('write: {push: {allow: ["octo/a"], ci_merge: ["octo/a"]}}\nnotify: {routes: [{repos: ["octo/a"], channel: work-prs}]}'))


def cm(body, user="User", assoc="OWNER"):
    return {"body": body, "user": {"type": user}, "author_association": assoc}


def prs(rig, n):
    return [x for x in rig.p.feed() if x["id"].startswith("pr-")]


@sync
async def test_ci_merge_repo_posts_no_ready_notice_and_stays_silent_when_merged(tmp_path):
    rig = ci_rig(tmp_path)
    n = pr(rig)
    assert await rig.p.pr_notice("octo/a", n) == "" and not prs(rig, n)
    await rig.p.sweep()
    assert not prs(rig, n) and (("octo/a", n)) in rig.p._watch          # pending: keep watching, say nothing
    rig.fake.pulls[n - 1].update(merged=True, state="closed")
    await rig.p.sweep()
    assert not prs(rig, n) and not rig.p._watch                          # merged: nothing to say, watch ends


@sync
@pytest.mark.parametrize("pulls,state,rule", [
    ({"comments": [cm("spec-merge: needs-human: path-outside\n\nx")]}, "needs-human", "path-outside"),
    ({"comments": [cm("spec-merge: needs-human: size"), cm("spec-merge: failed: HTTP 409")]}, "failed", "HTTP 409"),  # newest wins
    ({"labels": ["needs-human"]}, "needs-human", ""),
    ({"state": "closed"}, "closed", ""),
])
async def test_the_merger_outcome_becomes_one_notice(tmp_path, pulls, state, rule):
    rig = ci_rig(tmp_path)
    n = pr(rig)
    await rig.p.pr_notice("octo/a", n)
    rig.fake.pulls[n - 1].update(pulls)
    assert await rig.p.pr_status("octo/a", n) == {"state": state, "rule": rule}
    await rig.p.sweep()
    await rig.p.sweep()
    (item,) = prs(rig, n)
    assert state in item["text"] and item["channel"] == "work-prs" and not rig.p._watch


@sync
@pytest.mark.parametrize("c", [cm("spec-merge: merged", user="Bot"), cm("spec-merge: merged", assoc="NONE"),
                               cm("please spec-merge: merged"), cm("spec-merge: needs-human: <script>")])
async def test_only_a_trusted_exact_first_line_counts(tmp_path, c):
    rig = ci_rig(tmp_path)
    n = pr(rig)
    rig.fake.pulls[n - 1]["comments"] = [c]
    assert (await rig.p.pr_status("octo/a", n))["state"] == "pending"    # merged is GitHub's flag, never a comment


@sync
async def test_status_refuses_other_repos_and_branches(tmp_path):
    rig = ci_rig(tmp_path)
    assert await rig.p.pr_status("octo/b", pr(rig, repo="octo/b")) is None   # not eligible
    assert await rig.p.pr_status("octo/a", pr(rig, head="main")) is None     # not a namespace PR
    assert await rig.p.pr_status("octo/a", 99) is None
