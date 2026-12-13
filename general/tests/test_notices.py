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
CIO = {"notify": {"events": ["pr_open", "pr_merged"]}}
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
async def test_pr_open_is_held_then_posted_as_one_line_with_the_link_wrapped():
    rig = Rig(**{"octo/a": {"notify": {"channel": "work-prs"}}})
    n = rig.pr(title="Fix <b>@channel</b> [click](http://evil)")
    assert await rig.p.pr_notice("octo/a", n) == ""
    assert not rig.items() and ("octo/a", n) in rig.p._held     # held: nothing posted yet
    await rig.p.sweep()                                          # no CI at all: released after one cycle
    (item,) = rig.items()
    assert item["text"] == f"Ready for review: [a #{n}](https://github.com/octo/a/pull/{n}) Fix bchannel/b clickhttp://evil"  # exact, no markup of the title's own
    assert item["channel"] == "work-prs" and not rig.p._held
    assert await rig.p.pr_notice("octo/a", n) == "" and len(rig.items()) == 1   # asked again: still one
    assert next(e for e in rig.events() if e["event"] == "notify")["reason"] == f"pr {n}"


@sync
async def test_a_repo_without_a_channel_goes_to_the_default_channel():
    rig = Rig()
    assert await rig.p.pr_notice("octo/a", rig.pr()) == ""
    await rig.p.sweep()
    assert "channel" not in rig.p.feed()[-1]


GREEN = [{"status": "completed", "conclusion": "success"}]
CIREAD = {"grants": {"push": {"ci_read": True}}}


@sync
@pytest.mark.parametrize("checks,minutes,lead", [
    (GREEN, 0, "Ready for review: "),
    ([{"status": "completed", "conclusion": "failure"}], 0, "CI failed: "),
    ([{"status": "in_progress", "conclusion": None}], 0, None),                 # still running: keep holding
    ([{"status": "in_progress", "conclusion": None}], 31, "CI still running: "),  # window ends (30 minutes for a repo with no merger)
])
async def test_a_repo_without_a_merger_is_released_by_its_check_runs(checks, minutes, lead):
    rig = Rig(**{"octo/a": CIREAD})
    n = rig.pr()
    rig.fake.check_runs["octo/a"] = checks
    await rig.p.pr_notice("octo/a", n)
    rig.clk.t += minutes * 60
    await rig.p.sweep()
    if lead is None:
        assert not rig.items() and ("octo/a", n) in rig.p._held
    else:
        (item,) = rig.items()
        assert item["text"].startswith(lead)


@sync
async def test_a_pr_merged_inside_the_window_posts_nothing_and_a_merger_repo_says_waiting_at_the_end():
    rig = Rig(**{"octo/a": CIO, "octo/b": CIO})
    n, m = rig.pr(), rig.pr(repo="octo/b")
    await rig.p.pr_notice("octo/a", n)
    await rig.p.pr_notice("octo/b", m)
    await rig.p.sweep()
    assert not rig.items()                                            # CI merger has not answered: still held
    rig.fake.pulls[n - 1].update(merged=True, state="closed", comments=[cm("spec-merge: merged")])
    rig.clk.t += 11 * 60                                              # the 10 minute window of a merger repo ends
    await rig.p.sweep()
    (item,) = rig.items()                                             # octo/a merged in time: nothing; octo/b still pending: say so
    assert item["text"].startswith("Waiting on CI: [b #2]") and not rig.p._held and ("octo/a", n) not in rig.p._watch


@sync
async def test_a_hold_survives_a_restart_and_posts_exactly_once(tmp_path):
    rig = Rig()
    state = str(tmp_path / "holds.json")
    audit = AuditLog(io.StringIO())
    mk = lambda: Notices(App(rig.fake.client_id, PRIV, rig.fake.client(), audit=audit), lambda: rig.policy, audit, clock=rig.clk, state_path=state)  # noqa: E731
    first = mk()
    n = rig.pr()
    await first.pr_notice("octo/a", n)
    again = mk()                                                      # the broker restarted mid-hold
    assert ("octo/a", n) in again._held
    await again.sweep()
    await again.sweep()
    assert len([x for x in again.feed() if x["id"] == f"pr-octo/a-{n}"]) == 1 and not again._held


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
async def test_a_human_merge_edits_the_posted_notice_and_a_ci_merge_deletes_it():
    rig = Rig(**{"octo/a": {"notify": {"events": ["pr_open", "pr_merged"], "hold_minutes": 0}}})
    h, c = rig.pr(), rig.pr()
    for n in (h, c):
        await rig.p.pr_notice("octo/a", n)
    await rig.p.sweep()                                               # zero hold, nothing pending in the merger: both posted
    assert len(rig.items()) == 2
    rig.fake.pulls[h - 1].update(merged=True, state="closed")         # merged by a person
    rig.fake.pulls[c - 1].update(merged=True, state="closed", comments=[cm("spec-merge: merged")])
    await rig.p.sweep()
    by = {x["id"]: x for x in rig.items()}
    assert by[f"pr-octo/a-{h}"]["text"].startswith("Merged: ") and "gone" not in by[f"pr-octo/a-{h}"]   # edited
    assert by[f"pr-octo/a-{c}"]["gone"] is True                       # deleted


@sync
@pytest.mark.parametrize("pulls,state,rule", [
    ({"comments": [cm("spec-merge: needs-human: path-outside\n\nx")]}, "needs-human", "path-outside"),
    ({"comments": [cm("spec-merge: needs-human: size"), cm("spec-merge: failed: HTTP 409")]}, "failed", "HTTP 409"),  # newest wins
    ({"labels": ["needs-human"]}, "needs-human", ""),
])
async def test_the_merger_outcome_becomes_one_notice(pulls, state, rule):
    rig = Rig(**{"octo/a": CI})
    n = rig.pr()
    await rig.p.pr_notice("octo/a", n)
    rig.fake.pulls[n - 1].update(pulls)
    assert await rig.p.pr_status("octo/a", n) == {"state": state, "rule": rule}
    await rig.p.sweep()
    await rig.p.sweep()
    (item,) = rig.items()  # once, whether the PR was held or not
    assert ("CI failed" if state == "failed" else "Needs a human") in item["text"] and item["channel"] == "work-prs" and not rig.p._watch and not rig.p._held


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
