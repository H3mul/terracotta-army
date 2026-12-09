"""Pull-request notices: what the broker tells the chat about an agent's PR, per the repo's resolved `notify.events`.

`pr_open` posts a "ready for review" link; `pr_merged` watches the PR for the CI merger's outcome and posts it; `pr_stalled` posts when a
watched PR has no outcome by the end of the watch window. The sandbox names a repo and a number; the broker reads the PR itself with
the Pusher App, so the text and the link are GitHub's, never the sandbox's. (The broker holds no write token: pushes go through the gate.)
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Callable
from typing import Any

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError, Installation
from terracotta_general.policy_tree.models import NotifyEvent
from terracotta_general.policy_tree.policyset import PolicySet

DAY = 86400
# The fixed first line a CI merger leaves on a pull request (ta-spec-submissions D4); nothing else in a comment is read.
SPEC_MERGE = re.compile(r"spec-merge: (merged|needs-human|failed)(?:: ([a-z0-9-]{1,40}|HTTP \d{3}))?")
WATCH_FOR = 7 * DAY
LISTING_PERMS = {"metadata": "read"}


class Notices:
    def __init__(self, app: App, policy: Callable[[], PolicySet], audit: AuditLog, clock: Callable[[], float] = time.time):
        self._app, self._policy, self._audit, self._clock = app, policy, audit, clock
        self._notices: dict[str, tuple[str, str]] = {}  # id -> (text, channel), newest last; the controller posts each id once
        self._watch: dict[tuple[str, int], float] = {}  # PRs waiting for an outcome or the end of the window -> since

    # --- looking at the Pusher App's installations (`repo-onboard`) ---------------------------------------

    async def installation(self, owner: str) -> Installation | None:
        """The Pusher App's installation on `owner` (None: none, or suspended)."""
        return next((i for i in await self._app.installations() if i.login.lower() == owner.lower() and not i.suspended), None)

    async def covers(self, repo: str) -> bool:
        """Is the Pusher App installed on this repo right now?"""
        try:
            await self._app.installation_for_repo(repo)
            return True
        except GitHubError as e:
            if str(e) == "github-not-installed":
                return False
            raise

    async def installed_repos(self) -> list[str]:
        """owner/name of every repo the Pusher App is installed on."""
        out: list[str] = []
        for inst in await self._app.installations():
            if inst.suspended:
                continue
            tok = await self._app.installation_token(inst.id, None, LISTING_PERMS)
            try:
                out += [f"{inst.login}/{n}".lower() for n in await self._app.list_repos(tok)]
            finally:
                with contextlib.suppress(GitHubError):
                    await self._app.revoke(tok)
        return sorted(out)

    # --- notices ----------------------------------------------------------------------------------

    def notice(self, nid: str, text: str, channel: str = "") -> None:
        """Text for a chat message: repo content (a PR title) may be in it, so only plain characters pass. One notice per id."""
        self._notices.pop(nid, None)
        self._notices[nid] = (re.sub(r"[^A-Za-z0-9 ._:/,()+'-]", "", text)[:300], channel)
        while len(self._notices) > 50:
            del self._notices[next(iter(self._notices))]

    def feed(self) -> list[dict[str, Any]]:
        return [{"id": k, "text": t, **({"channel": c} if c else {})} for k, (t, c) in self._notices.items()]

    async def _pr(self, repo: str, number: int) -> dict[str, Any] | None:
        """The open or closed PR from GitHub if it is one the gate could have pushed: its head is an allowed branch of this repo's own."""
        try:
            inst = await self._app.installation_for_repo(repo)
            tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], {"pull_requests": "read", "metadata": "read"})
        except GitHubError:
            return None
        try:
            call = self._app.requester(tok)
            r = await call("GET", f"/repos/{repo}/pulls/{number}")
            pr = r.json() if r.status_code == 200 else {}
            gate, default = self._policy().gate(repo), pr["base"]["repo"]["default_branch"]
            head = str(pr["head"]["ref"])
            if str(pr["head"]["repo"]["full_name"]).lower() != repo or gate.is_denied(head, default) or not gate.opens(head, default):
                return None
            pr["_comments"] = []
            if pr.get("state") == "open" and not pr.get("merged"):
                c = await call("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100")  # ponytail: first 100 comments, paginate if a PR ever has more
                pr["_comments"] = c.json() if c.status_code == 200 else []
            return dict(pr)
        except (KeyError, TypeError, ValueError, AttributeError, GitHubError):
            return None
        finally:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)

    async def pr_notice(self, repo: str, number: int) -> str:
        """Act on "an agent opened PR number" per the repo's `notify.events`. "" on success, else the reason."""
        repo, pol = repo.lower(), self._policy()
        if not pol.gate_eligible(repo).allowed:
            return "not a repo the gate serves"
        pr = await self._pr(repo, number)
        if pr is None or pr.get("state") != "open":
            return "no open pull request from an allowed branch"
        n = pol.notify(repo)
        if {NotifyEvent.PR_MERGED, NotifyEvent.PR_STALLED} & set(n.events) and (repo, number) not in self._watch:
            self._watch[(repo, number)] = self._clock()
            while len(self._watch) > 50:
                del self._watch[next(iter(self._watch))]
        nid = f"pr-{repo}-{number}"
        if NotifyEvent.PR_OPEN in n.events and nid not in self._notices:
            self.notice(nid, f"Pull request ready for review in {repo}: {str(pr.get('title', ''))[:100]} https://github.com/{repo}/pull/{number}", n.channel or "")
            self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {number}")
        return ""

    @staticmethod
    def _outcome(pr: dict[str, Any]) -> dict[str, str]:
        """{"state": pending|merged|needs-human|failed|closed, "rule"}. Only the fixed `spec-merge:` first line of a comment by a repo
        owner/member user (not a bot) counts, then the `needs-human` label; GitHub's own `merged` flag decides merged."""
        if pr.get("merged"):
            return {"state": "merged", "rule": ""}
        if pr.get("state") != "open":
            return {"state": "closed", "rule": ""}
        for c in reversed(pr["_comments"]):
            m = SPEC_MERGE.fullmatch(str(c.get("body", "")).split("\n", 1)[0].strip())
            if m and c["user"]["type"] == "User" and c.get("author_association") in ("OWNER", "MEMBER"):
                return {"state": m[1], "rule": m[2] or ""}
        if any(x.get("name") == "needs-human" for x in pr.get("labels", [])):
            return {"state": "needs-human", "rule": ""}
        return {"state": "pending", "rule": ""}

    async def pr_status(self, repo: str, number: int) -> dict[str, str] | None:
        """Where an agent's PR stands; None if it cannot be read or is not an allowed-branch PR on a repo the gate serves."""
        repo = repo.lower()
        if not self._policy().gate_eligible(repo).allowed or (pr := await self._pr(repo, number)) is None:
            return None
        return self._outcome(pr)

    async def _watch_prs(self) -> None:
        for (repo, n), since in list(self._watch.items()):
            pol = self._policy()
            on, channel = pol.notify(repo).events, pol.notify(repo).channel or ""
            if not {NotifyEvent.PR_MERGED, NotifyEvent.PR_STALLED} & set(on):
                del self._watch[(repo, n)]  # the policy no longer asks for it
                continue
            st = await self.pr_status(repo, n)
            url = f"https://github.com/{repo}/pull/{n}"
            if st is None or st["state"] == "pending":
                if self._clock() - since > WATCH_FOR:
                    del self._watch[(repo, n)]
                    if NotifyEvent.PR_STALLED in on:
                        self.notice(f"stalled-{repo}-{n}", f"Pull request has had no outcome for a week in {repo} {url}", channel)
                        self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} stalled")
                continue
            del self._watch[(repo, n)]
            if NotifyEvent.PR_MERGED in on:
                why = f" ({st['rule']})" if st["rule"] else ""
                text = (f"Pull request merged in {repo} {url}" if st["state"] == "merged"
                        else f"Pull request needs a human in {repo}: {st['state']}{why} {url}")
                self.notice(f"pr-{repo}-{n}", text, channel)
                self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} {st['state']}")

    async def sweep(self) -> None:
        await self._watch_prs()

    async def run(self, every: float = 60.0) -> None:
        while True:
            try:
                await self.sweep()
            except Exception as e:  # noqa: BLE001 - the loop must outlive one bad pass
                self._audit.write("refused", level="push", reason=e.__class__.__name__)
            await asyncio.sleep(every)
