"""Pull-request notices: what the broker tells the chat about an agent's PR, per the repo's resolved `notify.events`.

`pr_open` posts a "ready for review" link; `pr_merged` watches the PR for the CI merger's outcome and posts it; `pr_stalled` posts when a
watched PR has no outcome by the end of the watch window. The sandbox names a repo and a number; the broker reads the PR itself with
the Pusher App, so the text and the link are GitHub's, never the sandbox's. (The broker holds no write token: pushes go through the gate.)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import pathlib
import re
import time
from collections.abc import Callable
from typing import Any

from terracotta_general.audit import AuditLog
from terracotta_general.github import CI_READ, App, GitHubError, Installation
from terracotta_general.policy_tree.models import NotifyEvent
from terracotta_general.policy_tree.policyset import PolicySet

DAY = 86400
# The fixed first line a CI merger leaves on a pull request (ta-spec-submissions D4); nothing else in a comment is read.
SPEC_MERGE = re.compile(r"spec-merge: (merged|needs-human|failed)(?:: ([a-z0-9-]{1,40}|HTTP \d{3}))?")
WATCH_FOR = 7 * DAY
LISTING_PERMS = {"metadata": "read"}


class Notices:
    def __init__(self, app: App, policy: Callable[[], PolicySet], audit: AuditLog, clock: Callable[[], float] = time.time,
                 state_path: str | None = None):
        self._app, self._policy, self._audit, self._clock = app, policy, audit, clock
        self._notices: dict[str, tuple[str, str, bool]] = {}  # id -> (text, channel, gone), newest last; the controller posts each id once, edits it when the text changes, deletes it when gone
        self._watch: dict[tuple[str, int], float] = {}  # PRs waiting for an outcome or the end of the window -> since
        self._state = pathlib.Path(state_path) if state_path else None
        self._held: dict[tuple[str, int], float] = {}  # pr_open notices held until CI has had its say -> since; persisted so a restart neither loses nor repeats one
        try:
            self._held = {(r, int(n)): float(t) for r, n, t in json.loads(self._state.read_text())} if self._state else {}
        except (OSError, ValueError, TypeError):
            pass

    def _save(self) -> None:
        if self._state:
            with contextlib.suppress(OSError):
                self._state.write_text(json.dumps([[r, n, t] for (r, n), t in self._held.items()]))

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

    @staticmethod
    def clean(title: str) -> str:
        """Repo content (a PR title) in a chat message: plain characters only, no brackets, so it cannot make a link of its own."""
        return re.sub(r"[^A-Za-z0-9 ._:/,+'-]", "", title)[:100]

    def notice(self, nid: str, text: str, channel: str = "", gone: bool = False) -> None:
        """Text for a chat message; a title in it went through `clean`. One notice per id: the same id with new text is an edit of its post, `gone` deletes it."""
        self._notices.pop(nid, None)
        self._notices[nid] = (re.sub(r"[^A-Za-z0-9 ._:/,()+'\[\]#-]", "", text)[:300], channel, gone)
        while len(self._notices) > 50:
            del self._notices[next(iter(self._notices))]

    def feed(self) -> list[dict[str, Any]]:
        return [{"id": k, "text": t, **({"channel": c} if c else {}), **({"gone": True} if g else {})} for k, (t, c, g) in self._notices.items()]

    @staticmethod
    def _line(repo: str, n: int, title: str, lead: str = "") -> str:
        """One line: the state, the link as `[repo-name #PR](url)`, the PR title. The text and link come from GitHub, never the sandbox."""
        return f"{lead}[{repo.split('/', 1)[1]} #{n}](https://github.com/{repo}/pull/{n}) {Notices.clean(title)}".strip()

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
            # a merged PR's comments tell a CI merge from a human one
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
        if NotifyEvent.PR_OPEN in n.events and f"pr-{repo}-{number}" not in self._notices and (repo, number) not in self._held:
            self._held[(repo, number)] = self._clock()  # not posted yet: the hold step releases it once CI has had its say
            self._save()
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

    @staticmethod
    def _ci_merged(pr: dict[str, Any]) -> bool:
        """Did the CI merger merge it (its fixed `spec-merge: merged` line, by an owner or member user)?"""
        return any((m := SPEC_MERGE.fullmatch(str(c.get("body", "")).split("\n", 1)[0].strip())) and m[1] == "merged" and c["user"]["type"] == "User"
                   and c.get("author_association") in ("OWNER", "MEMBER") for c in pr["_comments"])

    async def pr_status(self, repo: str, number: int) -> dict[str, str] | None:
        """Where an agent's PR stands; None if it cannot be read or is not an allowed-branch PR on a repo the gate serves."""
        repo = repo.lower()
        if not self._policy().gate_eligible(repo).allowed or (pr := await self._pr(repo, number)) is None:
            return None
        return self._outcome(pr)

    async def _checks(self, repo: str, sha: str) -> str:
        """The head commit's check runs: green, failed, running, or none (no runs, or the repo does not grant `ci_read`)."""
        if not self._policy().ci_read(repo):
            return "none"
        try:
            inst = await self._app.installation_for_repo(repo)
            tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], {**CI_READ, "metadata": "read"})
        except GitHubError:
            return "none"
        try:
            r = await self._app.requester(tok)("GET", f"/repos/{repo}/commits/{sha}/check-runs?per_page=100")
            runs = r.json().get("check_runs", []) if r.status_code == 200 else []
        except (ValueError, AttributeError, GitHubError):
            return "none"
        finally:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)
        if not runs:
            return "none"
        if any(x.get("status") != "completed" for x in runs):
            return "running"
        return "green" if all(x.get("conclusion") in ("success", "neutral", "skipped") for x in runs) else "failed"

    def hold_seconds(self, repo: str) -> float:
        n = self._policy().notify(repo)
        return 60.0 * (n.hold_minutes if n.hold_minutes is not None else 10 if NotifyEvent.PR_MERGED in n.events else 30)

    async def _release_held(self) -> None:
        """Post a held `pr_open` notice only when CI has had its say (ta-chat-adapter 12.5). A PR merged or closed meanwhile posts nothing.
        A repo that notifies `pr_merged` has a CI merger: its `needs-human` and `failed` are posted by `_watch_prs`; here only the
        window's end ("waiting on CI"). Any other repo is judged by its check runs."""
        for (repo, n), since in list(self._held.items()):
            pol = self._policy()
            ev, channel = pol.notify(repo).events, pol.notify(repo).channel or ""
            pr = await self._pr(repo, n) if NotifyEvent.PR_OPEN in ev else None
            if pr is None or pr.get("state") != "open" or pr.get("merged"):
                self._held.pop((repo, n))  # merged, closed, or no longer wanted: nothing to say
                self._save()
                continue
            title, ci_merger, late = str(pr.get("title", "")), NotifyEvent.PR_MERGED in ev, self._clock() - since >= self.hold_seconds(repo)
            lead = None
            if ci_merger:
                if self._outcome(pr)["state"] != "pending":
                    continue  # needs-human or failed: `_watch_prs` posts it this sweep
                lead = "Waiting on CI: " if late else None
            else:
                checks = await self._checks(repo, str(pr.get("head", {}).get("sha", "")))
                lead = {"green": "Ready for review: ", "none": "Ready for review: ", "failed": "CI failed: "}.get(checks, "CI still running: " if late else None)
            if lead is None:
                continue
            self._held.pop((repo, n))
            self._save()
            self.notice(f"pr-{repo}-{n}", self._line(repo, n, title, lead), channel)
            self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n}")

    async def _watch_prs(self) -> None:
        for (repo, n), since in list(self._watch.items()):
            pol = self._policy()
            on, channel = pol.notify(repo).events, pol.notify(repo).channel or ""
            if not {NotifyEvent.PR_MERGED, NotifyEvent.PR_STALLED} & set(on):
                del self._watch[(repo, n)]  # the policy no longer asks for it
                continue
            pr = await self._pr(repo, n) if pol.gate_eligible(repo).allowed else None
            st, title = (self._outcome(pr), str(pr.get("title", ""))) if pr else (None, "")
            url = f"https://github.com/{repo}/pull/{n}"
            if st is None or st["state"] == "pending":
                if self._clock() - since > WATCH_FOR:
                    del self._watch[(repo, n)]
                    if NotifyEvent.PR_STALLED in on:
                        self.notice(f"stalled-{repo}-{n}", f"Pull request has had no outcome for a week in {repo} {url}", channel)
                        self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} stalled")
                continue
            del self._watch[(repo, n)]
            held = self._held.pop((repo, n), None) is not None
            if held:
                self._save()
            if NotifyEvent.PR_MERGED not in on:
                continue
            nid, existing = f"pr-{repo}-{n}", self._notices.get(f"pr-{repo}-{n}")
            if st["state"] in ("merged", "closed"):
                if existing:  # resolve the open post: the CI merger's merge (or a closed PR) deletes it, a human's merge edits it to the new state (12.1)
                    gone = st["state"] == "closed" or bool(pr and self._ci_merged(pr))
                    self.notice(nid, self._line(repo, n, title, "Merged: " if st["state"] == "merged" else "Closed: "), channel, gone=gone)
                    self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} {st['state']}")
                continue
            why = f" ({st['rule']})" if st["rule"] else ""
            self.notice(nid, self._line(repo, n, title, "CI failed: " if st["state"] == "failed" else f"Needs a human{why}: "), channel)
            self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} {st['state']}")

    async def sweep(self) -> None:
        await self._release_held()
        await self._watch_prs()

    async def run(self, every: float = 60.0) -> None:
        while True:
            try:
                await self.sweep()
            except Exception as e:  # noqa: BLE001 - the loop must outlive one bad pass
                self._audit.write("refused", level="push", reason=e.__class__.__name__)
            await asyncio.sleep(every)
