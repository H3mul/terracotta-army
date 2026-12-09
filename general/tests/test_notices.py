"""PR notices follow the repo's resolved `notify.events` (ta-policy-tree 10.2): pr_open, pr_merged, pr_stalled."""

import asyncio
import functools
import io
import json

import pytest
from factory import policy_set
from fake_github import FakeGitHub, new_keypair

from terracotta_general.audit import AuditLog
from terracotta_general.github import App
from terracotta_general.notices import WATCH_FOR, Notices

PRIV, PUB = new_keypair()
CI = {"notify": {"events": ["pr_merged", "pr_stalled"], "channel": "work-prs"}}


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
    def __init__(self, **repos):
        self.clk, self.buf = Clock(), io.StringIO()
        self.fake = FakeGitHub(PUB, {1: ("octo", ["a", "b", "c"])}, clock=self.clk)
        audit = AuditLog(self.buf)
        self.policy = policy_set(None, **(repos or {"octo/a": {}}))
        self.p = Notices(App(self.fake.client_id, PRIV, self.fake.client(), audit=audit), lambda: self.policy, audit, clock=self.clk)

    def pr(self, repo="octo/a", head="ta/x", **kw):
        self.fake.pulls.append({"repo": repo, "head": head, "base": "main", "title": "t", **kw})
        return len(self.fake.pulls)

    def items(self):
        return [x for x in self.p.feed() if x["id"].split("-")[0] in ("pr", "stalled")]

    def events(self):
        return [json.loads(x) for x in self.buf.getvalue().splitlines()]


def cm(body, user="User", assoc="OWNER"):
    return {"body": body, "user": {"type": user}, "author_association": assoc}


@sync
async def test_pr_open_posts_one_notice_read_from_github_and_routed_by_channel():
    rig = Rig(**{"octo/a": {"notify": {"channel": "work-prs"}}})
    n = rig.pr(title="Fix <b>@channel</b> [click](http://evil)")
    assert await rig.p.pr_notice("octo/a", n) == ""
    item = next(x for x in rig.p.feed() if x["id"] == f"pr-octo/a-{n}")
    assert item["channel"] == "work-prs" and f"https://github.com/octo/a/pull/{n}" in item["text"]
    assert not any(c in item["text"].replace(f"https://github.com/octo/a/pull/{n}", "") for c in "@<>[]*`")  # no markup, no mentions
    assert await rig.p.pr_notice("octo/a", n) == "" and len(rig.items()) == 1
    assert next(e for e in rig.events() if e["event"] == "notify")["reason"] == f"pr {n}"


@sync
async def test_a_repo_without_a_channel_goes_to_the_default_channel():
    rig = Rig()
    assert await rig.p.pr_notice("octo/a", rig.pr()) == ""
    assert "channel" not in rig.p.feed()[-1]


@sync
async def test_empty_notify_on_is_silence():
    rig = Rig(**{"octo/a": {"notify": {"events": []}}})
    n = rig.pr()
    assert await rig.p.pr_notice("octo/a", n) == "" and not rig.items() and not rig.p._watch


@sync
async def test_pr_notice_refuses_anything_that_is_not_an_open_pr_from_an_allowed_branch():
    rig = Rig(**{"octo/a": {}, "octo/c": {"grants": {"push": {"enabled": False}}}})
    assert "not a repo the gate serves" in await rig.p.pr_notice("octo/c", rig.pr(repo="octo/c"))  # push off
    assert "not a repo the gate serves" in await rig.p.pr_notice("octo/b", rig.pr(repo="octo/b"))  # not a member
    for bad in (rig.pr(head="main"), rig.pr(head="other"), rig.pr(state="closed"), rig.pr(repo="evil/fork"), 99):
        assert "no open pull request" in await rig.p.pr_notice("octo/a", bad)
    assert not rig.items()


@sync
async def test_a_repo_override_of_allowed_refs_changes_which_branches_are_announced():
    rig = Rig(**{"octo/a": {"grants": {"push": {"allowed_refs": ["feat/**"]}}}})
    assert "no open pull request" in await rig.p.pr_notice("octo/a", rig.pr(head="ta/x"))
    assert await rig.p.pr_notice("octo/a", rig.pr(head="feat/x")) == ""


@sync
async def test_pr_merged_posts_no_ready_notice_and_reports_the_outcome():
    rig = Rig(**{"octo/a": CI})
    n = rig.pr()
    assert await rig.p.pr_notice("octo/a", n) == "" and not rig.items()
    await rig.p.sweep()
    assert not rig.items() and ("octo/a", n) in rig.p._watch          # pending: keep watching, say nothing
    rig.fake.pulls[n - 1].update(merged=True, state="closed")
    await rig.p.sweep()
    (item,) = rig.items()
    assert "merged in octo/a" in item["text"] and item["channel"] == "work-prs" and not rig.p._watch


@sync
@pytest.mark.parametrize("pulls,state,rule", [
    ({"comments": [cm("spec-merge: needs-human: path-outside\n\nx")]}, "needs-human", "path-outside"),
    ({"comments": [cm("spec-merge: needs-human: size"), cm("spec-merge: failed: HTTP 409")]}, "failed", "HTTP 409"),  # newest wins
    ({"labels": ["needs-human"]}, "needs-human", ""),
    ({"state": "closed"}, "closed", ""),
])
async def test_the_merger_outcome_becomes_one_notice(pulls, state, rule):
    rig = Rig(**{"octo/a": CI})
    n = rig.pr()
    await rig.p.pr_notice("octo/a", n)
    rig.fake.pulls[n - 1].update(pulls)
    assert await rig.p.pr_status("octo/a", n) == {"state": state, "rule": rule}
    await rig.p.sweep()
    await rig.p.sweep()
    (item,) = rig.items()
    assert state in item["text"] and item["channel"] == "work-prs" and not rig.p._watch


@sync
async def test_pr_stalled_posts_when_the_watch_window_passes_without_an_outcome():
    rig = Rig(**{"octo/a": CI, "octo/b": {"notify": {"events": ["pr_merged"]}}})
    n, m = rig.pr(), rig.pr(repo="octo/b")
    await rig.p.pr_notice("octo/a", n)
    await rig.p.pr_notice("octo/b", m)
    rig.clk.t += WATCH_FOR + 1
    await rig.p.sweep()
    (item,) = rig.items()  # octo/b did not ask for pr_stalled
    assert item["id"] == f"stalled-octo/a-{n}" and "no outcome" in item["text"] and not rig.p._watch


@sync
async def test_the_watch_ends_when_the_policy_stops_asking():
    rig = Rig(**{"octo/a": CI})
    await rig.p.pr_notice("octo/a", rig.pr())
    rig.policy = policy_set(None, **{"octo/a": {"notify": {"events": []}}})
    await rig.p.sweep()
    assert not rig.p._watch and not rig.items()


@sync
@pytest.mark.parametrize("c", [cm("spec-merge: merged", user="Bot"), cm("spec-merge: merged", assoc="NONE"),
                               cm("please spec-merge: merged"), cm("spec-merge: needs-human: <script>")])
async def test_only_a_trusted_exact_first_line_counts(c):
    rig = Rig(**{"octo/a": CI})
    n = rig.pr()
    rig.fake.pulls[n - 1]["comments"] = [c]
    assert (await rig.p.pr_status("octo/a", n))["state"] == "pending"    # merged is GitHub's flag, never a comment


@sync
async def test_status_refuses_other_repos_and_branches():
    rig = Rig(**{"octo/a": CI})
    assert await rig.p.pr_status("octo/b", rig.pr(repo="octo/b")) is None   # not a member
    assert await rig.p.pr_status("octo/a", rig.pr(head="main")) is None     # not an allowed branch
    assert await rig.p.pr_status("octo/a", 99) is None
