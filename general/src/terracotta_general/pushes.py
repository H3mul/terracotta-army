"""The push tier: unattended 1-hour write tokens from the Pusher App, only for a confined repo.

GitHub cannot limit a token to a branch, so before every mint (and every renewal, and on a timer while a
token is live) the broker reads the repo's rulesets and refuses unless they keep the bot inside the
profile's namespace (`ruleset.confined`) and no workflow would run with secrets on a push there
(`ruleset.ci_findings`, unless the policy accepts it). Unverifiable means not confined. Tokens are one
repo, `contents` + `pull_requests` write, never `workflows` or `administration`, and are listed in a 0600
ledger so a crash cannot strand a live one (invariant I10).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from terracotta_general import ruleset
from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError, Installation, Token
from terracotta_general.ledger import Ledger
from terracotta_general.policy import Code, PolicyView, Tier

PUSH_PERMS = {"contents": "write", "pull_requests": "write", "metadata": "read"}  # never workflows or administration
CI_READ = {"checks": "read", "actions": "read", "statuses": "read"}  # added when write.push.ci_read is on; read only
CHECK_PERMS = {"contents": "read", "metadata": "read"}  # the token used to look at a repo before any write token exists
RECHECK = 900.0  # seconds a confinement result is trusted while a token is live
REMINT_BEFORE = 600.0
DAY = 86400
CLI = "terracotta-general"
# The fixed first line a CI merger leaves on a pull request (ta-spec-submissions D4); nothing else in a comment is read.
SPEC_MERGE = re.compile(r"spec-merge: (merged|needs-human|failed)(?:: ([a-z0-9-]{1,40}|HTTP \d{3}))?")
WATCH_FOR = 7 * DAY


class Eligibility(StrEnum):
    """The fixed words of `/v1/push-eligible` `reason` (the OpenAPI enum is checked against this)."""

    OK = "ok"
    STOPPED = "stopped"
    NOT_LISTED = "not_listed"
    DENIED = "denied"
    NOT_CONFINED = "not_confined"
    PUSH_TIER_OFF = "push_tier_off"


def _in_ns(branch: str, namespace: str) -> bool:
    return branch.startswith(namespace.removesuffix("**"))


@dataclass
class _Held:
    token: Token
    key: str  # ledger key
    checked: float


class PushGrants:
    def __init__(self, app: App, policy: Callable[[], PolicyView], audit: AuditLog, ledger: Ledger,
                 paused: Callable[[], bool] = lambda: False, clock: Callable[[], float] = time.time):
        self._app, self._policy, self._audit, self._ledger = app, policy, audit, ledger
        self._paused, self._clock = paused, clock
        self._held: dict[str, _Held] = {}  # repo -> live token
        self._spent: deque[tuple[float, str]] = deque()  # (when, repo) of each mint in the last day
        self._notices: dict[str, tuple[str, str]] = {}  # id -> (text, channel), newest last; the controller posts each id once
        self._unconfined: set[str] = set()  # repos with an open not-confined notice
        self._watch: dict[tuple[str, int], float] = {}  # ci_merge PRs announced, waiting for an outcome -> since

    # --- looking at a repo --------------------------------------------------------------------

    async def survey(self, repo: str) -> dict[str, Any]:
        """What the repo looks like to the bot's App: `confined` (None or the reason), `ci` (findings),
        `branches` (non-default branches outside the namespace). Raises GitHubError when it cannot look."""
        pol = self._policy()
        inst = await self._app.installation_for_repo(repo)
        tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], CHECK_PERMS)
        try:
            req, ns = self._app.requester(tok), pol.profile.namespace
            kind = pol.push_kind(repo)
            hidden_ok = pol.push_eligible(repo).allowed  # exact names only (loader): the PR that listed it is the check
            rulesets = await ruleset.fetch(req, repo)
            files = await ruleset.workflows(req, repo)
            found = (ruleset.ci_findings(files, ns) if kind == Tier.STANDARD
                     else ruleset.static_findings(files, pol.static_workflows(repo), ns) if kind == Tier.CRITICAL
                     else ruleset.ci_findings(files, ns))
            default = (await req("GET", f"/repos/{repo}")).json().get("default_branch")
            br = await req("GET", f"/repos/{repo}/branches?per_page=100")
            names = [b["name"] for b in br.json()] if br.status_code == 200 else []
            return {"confined": ruleset.confined(pol.profile, rulesets, hidden_ok, kind), "ci": found,
                    "rulesets": sorted(r.get("name", "") for r in rulesets),
                    "branches": [n for n in names if n != default and not _in_ns(n, ns)]}
        finally:
            with contextlib.suppress(GitHubError):  # read-only and short-lived either way
                await self._app.revoke(tok)

    async def assess(self, repo: str) -> str | None:
        """None if `repo` may be given a push token now; else the plain reason. Fails closed."""
        pol = self._policy()
        try:
            s = await self.survey(repo)
        except GitHubError as e:
            return "the Pusher App is not installed on this repo" if str(e) == "github-not-installed" else f"cannot verify: {e}"
        except (KeyError, ValueError, TypeError, AttributeError):
            return "cannot verify: unexpected GitHub answer"
        if s["confined"]:
            return str(s["confined"])
        if s["ci"] and (pol.push_kind(repo) == Tier.CRITICAL or not pol.ci_accepted(repo)):  # critical CI is never accepted
            return f"ci-exposed: {s['ci'][0]}" + (f" (+{len(s['ci']) - 1} more)" if len(s["ci"]) > 1 else "")
        return None

    async def installation(self, owner: str) -> Installation | None:
        """The Pusher App's installation on `owner` (None: none, or suspended)."""
        return next((i for i in await self._app.installations()
                     if i.login.lower() == owner.lower() and not i.suspended), None)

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
        """owner/name of every repo the Pusher App is installed on (the candidates for `repo-onboard`)."""
        out: list[str] = []
        for inst in await self._app.installations():
            if inst.suspended:
                continue
            tok = await self._app.installation_token(inst.id, None, {"metadata": "read"})  # a listing token
            try:
                out += [f"{inst.login}/{n}".lower() for n in await self._app.list_repos(tok)]
            finally:
                with contextlib.suppress(GitHubError):
                    await self._app.revoke(tok)
        return sorted(out)

    async def explain(self, repo: str) -> str:
        d = self._policy().push_eligible(repo)
        if not d.allowed:
            return f"not eligible: {d.reason}"
        return "eligible and confined" if (why := await self.assess(repo)) is None else f"eligible, but not confined: {why}"

    async def eligibility(self, repo: str) -> tuple[bool, Eligibility]:
        """The mint's own checks without a token (`ta-v1-scope-reset` A2): (ok, reason). Reasons are fixed words, never GitHub text."""
        repo = repo.lower()
        if self._paused():
            return False, Eligibility.STOPPED
        d = self._policy().push_eligible(repo)
        if not d.allowed:
            return False, Eligibility.NOT_LISTED if d.code in (Code.NOT_LISTED, Code.CRITICAL_NEEDS_ENTRY) else Eligibility.DENIED
        return (True, Eligibility.OK) if await self.assess(repo) is None else (False, Eligibility.NOT_CONFINED)

    # --- serving ------------------------------------------------------------------------------

    def _recent(self, repo: str | None = None) -> int:
        while self._spent and self._spent[0][0] <= self._clock() - DAY:
            self._spent.popleft()
        return sum(1 for _, r in self._spent if repo is None or r == repo)

    def notice(self, nid: str, text: str) -> None:
        """For callers outside this class (a refused policy release): one notice per id, posted by the controller."""
        self._notice(nid, text)

    def _notice(self, nid: str, text: str, channel: str = "") -> None:
        """Text for a chat message: repo content (a workflow file name, a PR title) may be in it, so only plain characters pass."""
        self._notices.pop(nid, None)
        self._notices[nid] = (re.sub(r"[^A-Za-z0-9 ._:/,()+'-]", "", text)[:300], channel)
        while len(self._notices) > 50:
            del self._notices[next(iter(self._notices))]

    def feed(self) -> list[dict[str, Any]]:
        return [{"id": k, "text": t, **({"channel": c} if c else {})} for k, (t, c) in self._notices.items()]

    async def pr_notice(self, repo: str, number: int) -> str:
        """Post a pull-request link to chat. "" on success, else the reason. The sandbox names only a repo and a
        number: the broker reads the PR itself, so the text and the link are GitHub's, never the sandbox's."""
        repo, pol = repo.lower(), self._policy()
        if not (pol.push_eligible(repo).allowed or pol.gate_eligible(repo).allowed):
            return "not a push-tier repo"
        nid = f"pr-{repo}-{number}"
        if nid in self._notices or (repo, number) in self._watch:
            return ""
        try:
            inst = await self._app.installation_for_repo(repo)
            tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], {"pull_requests": "read", "metadata": "read"})
        except GitHubError:
            return "could not look at the repo"
        try:
            r = await self._app.requester(tok)("GET", f"/repos/{repo}/pulls/{number}")
            pr = r.json() if r.status_code == 200 else {}
            ns = pol.profile.namespace
            if (pr.get("state") != "open" or not _in_ns(str(pr["head"]["ref"]), ns)
                    or str(pr["head"]["repo"]["full_name"]).lower() != repo):
                return "no open pull request from the namespace"
            title = str(pr.get("title", ""))[:100]
        except (KeyError, TypeError, ValueError, AttributeError, GitHubError):
            return "could not read the pull request"
        finally:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)
        if pol.ci_merge(repo):  # nothing for a human to do unless the merger says so (watched in sweep)
            self._watch[(repo, number)] = self._clock()
            while len(self._watch) > 50:
                del self._watch[next(iter(self._watch))]
            return ""
        self._notice(nid, f"Pull request ready for review in {repo}: {title} https://github.com/{repo}/pull/{number}",
                     pol.notify_channel(repo))
        self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {number}")
        return ""

    async def token_for(self, repo: str, caller: str) -> tuple[Token | None, str]:
        """(token, "") or (None, reason). A reason is only given for a repo the policy admits to this tier."""
        repo = repo.lower()
        if self._paused():
            return None, "emergency stop"
        if not self._policy().push_eligible(repo).allowed:
            return None, ""
        h = self._held.get(repo)
        if h and h.token.expires_at - self._clock() > REMINT_BEFORE:
            if self._clock() - h.checked < RECHECK:
                return h.token, ""
            if why := await self.assess(repo):
                await self._drift(repo, why)
                return None, why
            h.checked = self._clock()
            self._unconfined.discard(repo)
            return h.token, ""
        p = self._policy()
        if self._recent() >= p.per_day or self._recent(repo) >= p.per_repo_per_day(repo):
            self._audit.write("refused", repo=repo, level="push", reason="daily push limit reached")
            return None, "daily push limit reached"
        if len(self._held) - (1 if h else 0) >= p.max_concurrent:
            return None, "too many push tokens in use"
        if why := await self.assess(repo):
            self._audit.write("denied", repo=repo, level="push", caller=caller, reason=why[:200])
            if repo not in self._unconfined:
                self._unconfined.add(repo)
                self._notice(f"nc-{repo}", f"Push to {repo} was refused: {why}. Fix: scripts/repo-onboard.sh {repo}")
            return None, why
        self._unconfined.discard(repo)
        self._notices.pop(f"nc-{repo}", None)
        try:
            inst = await self._app.installation_for_repo(repo)
            tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]],
                                                  {**PUSH_PERMS, **(CI_READ if self._policy().ci_read(repo) else {})})
        except GitHubError as e:
            return None, f"could not mint: {e}"
        try:
            key = self._ledger.add(tok)
        except OSError:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)
            return None, "push token could not be kept"
        if h:
            await self._ledger.release(h.key)
        self._held[repo] = _Held(tok, key, self._clock())
        self._spent.append((self._clock(), repo))
        self._audit.write("grant", repo=repo, level="push", caller=caller, expires=int(tok.expires_at))
        self._notice(f"mint-{repo}-{int(self._clock())}",
                     f"Push access to {repo} on ta/** branches until {time.strftime('%H:%M', time.localtime(tok.expires_at))}.")
        return tok, ""

    # --- ending ---------------------------------------------------------------------------------

    async def _drift(self, repo: str, why: str) -> None:
        await self.revoke(repo, "ruleset-drift")
        self._audit.write("ruleset-drift", repo=repo, level="push", reason=why[:200])
        if repo not in self._unconfined:
            self._unconfined.add(repo)
            self._notice(f"nc-{repo}", f"Push token for {repo} revoked: {why}. Fix: scripts/repo-onboard.sh {repo}")

    async def revoke(self, repo: str, caller: str = "operator") -> int:
        h = self._held.pop(repo.lower(), None)
        if h is None:
            return 0
        await self._ledger.release(h.key)  # a failed revoke stays queued in the ledger, never lost
        self._audit.write("revoke", repo=repo.lower(), level="push", caller=caller)
        return 1

    async def revoke_all(self, caller: str = "operator") -> int:
        n = sum([await self.revoke(r, caller) for r in list(self._held)])
        await self._ledger.sweep(force=True)
        return n

    def outstanding(self) -> int:
        return self._ledger.pending()

    async def pr_status(self, repo: str, number: int) -> dict[str, Any] | None:
        """Where a spec PR stands: {"state": pending|merged|needs-human|failed|closed, "rule"}; None if it cannot be read
        or is not a namespace PR on an eligible repo. Only the fixed `spec-merge:` first line of a comment by a repo
        owner/member user (not a bot) counts, then the `needs-human` label; GitHub's own `merged` flag decides merged."""
        repo, pol = repo.lower(), self._policy()
        if not (pol.push_eligible(repo).allowed or pol.gate_eligible(repo).allowed):
            return None
        try:
            inst = await self._app.installation_for_repo(repo)
            tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], {"pull_requests": "read", "metadata": "read"})
        except GitHubError:
            return None
        try:
            call = self._app.requester(tok)
            r = await call("GET", f"/repos/{repo}/pulls/{number}")
            pr = r.json() if r.status_code == 200 else {}
            if (not _in_ns(str(pr["head"]["ref"]), pol.profile.namespace)
                    or str(pr["head"]["repo"]["full_name"]).lower() != repo):
                return None
            if pr.get("merged"):
                return {"state": "merged", "rule": ""}
            if pr.get("state") != "open":
                return {"state": "closed", "rule": ""}
            r = await call("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100")  # ponytail: first 100 comments, paginate if a PR ever has more
            for c in reversed(r.json() if r.status_code == 200 else []):
                m = SPEC_MERGE.fullmatch(str(c.get("body", "")).split("\n", 1)[0].strip())
                if m and c["user"]["type"] == "User" and c.get("author_association") in ("OWNER", "MEMBER"):
                    return {"state": m[1], "rule": m[2] or ""}
            if any(x.get("name") == "needs-human" for x in pr.get("labels", [])):
                return {"state": "needs-human", "rule": ""}
            return {"state": "pending", "rule": ""}
        except (KeyError, TypeError, ValueError, AttributeError, GitHubError):
            return None
        finally:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)

    async def _watch_prs(self) -> None:
        for (repo, n), since in list(self._watch.items()):
            st = await self.pr_status(repo, n)
            if st is None or st["state"] == "pending":
                if self._clock() - since > WATCH_FOR or (st is None and not self._policy().ci_merge(repo)):
                    del self._watch[(repo, n)]
                continue
            del self._watch[(repo, n)]
            if st["state"] != "merged":
                why = f" ({st['rule']})" if st["rule"] else ""
                self._notice(f"pr-{repo}-{n}", f"Pull request needs a human in {repo}: {st['state']}{why} https://github.com/{repo}/pull/{n}",
                             self._policy().notify_channel(repo))
                self._audit.write("notify", repo=repo, level="push", state="posted", reason=f"pr {n} {st['state']}")

    def status(self) -> list[dict[str, Any]]:
        return [{"repo": r, "expires": int(h.token.expires_at), "checked": int(h.checked)} for r, h in self._held.items()]

    async def sweep(self) -> None:
        """Drop tokens that expired or that policy no longer admits; re-check the ones due; retry revokes."""
        for repo, h in list(self._held.items()):
            if h.token.expires_at <= self._clock() or not self._policy().push_eligible(repo).allowed:
                await self.revoke(repo, "policy" if h.token.expires_at > self._clock() else "expiry")
            elif self._clock() - h.checked >= RECHECK and not self._paused():
                if why := await self.assess(repo):
                    await self._drift(repo, why)
                else:
                    h.checked = self._clock()
        await self._watch_prs()
        await self._ledger.sweep()

    async def run(self, every: float = 60.0) -> None:
        while True:
            try:
                await self.sweep()
            except Exception as e:  # noqa: BLE001 - the loop must outlive one bad pass
                self._audit.write("refused", level="push", reason=e.__class__.__name__)
            await asyncio.sleep(every)
