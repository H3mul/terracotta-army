"""`onboard` (module name kept from `harden`): confine repos, install the Apps, propose the policy change.

One operator login covers a batch (see D14 of ta-branch-confined-write).

Operator-initiated only (the admin socket; the sandbox API has no route here). The Admin App has no key:
the operator approves a device code, the user token is narrowed to administration on that one repo, the
rulesets are written, the token is revoked at once, and the result is re-read through the Pusher App.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import re
import secrets
import time
from collections.abc import Awaitable, Callable

from terracotta_general import policy_edit, ruleset
from terracotta_general.audit import AuditLog
from terracotta_general.github import DeviceCode, GitHubError, Installation, Token, Writer
from terracotta_general.policy import Policy
from terracotta_general.pushes import PushGrants
from terracotta_general.requests import APPROVAL_WINDOW

ADMIN_PERMS = {"administration": "write"}
MAX_REPOS = 20
SANDBOX_MAX_REPOS = 5  # a request from the workspace (D12b): small, and only for repos already allowed
SANDBOX_DAILY = 10  # requests per rolling day


class Hardens:
    def __init__(self, writer: Writer, pushes: PushGrants, policy: Callable[[], Policy], audit: AuditLog,
                 paused: Callable[[], bool] = lambda: False, approvers: tuple[str, ...] = (),
                 clock: Callable[[], float] = time.time,
                 lookup: Callable[[str], Awaitable[int | None]] | None = None,
                 policy_repo: str = "", policy_file: str = "deploy/broker.yaml",
                 auto_install: bool = False, device_flow: bool = True,
                 reader_installation: Callable[[str], Awaitable[Installation | None]] | None = None):
        # auto_install: adding repos to the Admin/Pusher installations with the user token. GitHub answers 403
        # (probe 1.8), so it is off and not configurable; the code stays until a token type that works is found.
        self._auto_install = auto_install
        # device_flow: the Admin-App `apply` (a device-flow login narrowed to administration). D21 drops that permission,
        # so the daemon turns it off and onboarding is `scripts/onboard.sh` on the operator's gh. Seam for the broker
        # OAuth flow: when it exists it replaces this path and calls `apply_token` with its ephemeral token.
        self._device_flow = device_flow
        self._reader_inst = reader_installation  # the Reader App's installation on an owner (None: not offered)
        self._w, self._pushes, self._policy, self._audit, self._paused = writer, pushes, policy, audit, paused
        self._approvers = frozenset(a.lower() for a in approvers)
        self._clock = clock
        self._lookup = lookup  # a repo's numeric id through an App that already sees it (the Reader, the Pusher)
        self._policy_repo, self._policy_file = policy_repo.lower(), policy_file
        self._notices: dict[str, str] = {}
        self._flows: dict[str, asyncio.Task] = {}
        self._state: dict[str, dict] = {}  # request id -> {repos, state, reason, results, pr}
        self._codes: dict[str, DeviceCode] = {}  # open sandbox-requested approvals: the chat card shows the code
        self._done: dict[str, str] = {}  # closed sandbox-requested approvals -> "approved" or a short reason
        self._asked: list[float] = []  # when sandbox requests were made
        self._asked_rids: set[str] = set()  # the workspace may read only its own requests

    async def dry_run(self, repo: str) -> dict:
        """What `apply` would change, with no login: the survey, and the rulesets it would write."""
        pol = self._policy()
        d = pol.push_eligible(repo)
        if not await self._pushes.covers(repo):  # the survey reads through the Pusher App, which cannot see the repo yet
            s = {"confined": "the Pusher App is not installed on this repo", "ci": [], "rulesets": [], "branches": []}
        else:
            s = await self._pushes.survey(repo)
        return {"repo": repo, "eligible": d.allowed, "why": d.reason, "confined": s["confined"], "ci": s["ci"],
                "ci_accepted": pol.ci_accepted(repo), "have": s["rulesets"], "branches": s["branches"],
                "will_write": [b["name"] for b in ruleset.build(pol.write.push.profile)],
                "auto_install": self._auto_install, "pusher_installed": await self._pushes.covers(repo)}

    async def _sandbox_gate(self, repos: list[str]) -> None:
        """Limits for a request that did not start at the operator's SSH session (D12b)."""
        if len(repos) > SANDBOX_MAX_REPOS:
            raise PermissionError(f"a workspace request takes at most {SANDBOX_MAX_REPOS} repos")
        if self._codes:
            raise PermissionError("a workspace onboarding request is already open")
        now = self._clock()
        self._asked = [t for t in self._asked if now - t < 86400]
        if len(self._asked) >= SANDBOX_DAILY:
            raise PermissionError(f"daily limit of {SANDBOX_DAILY} workspace requests reached")
        for r in repos:  # nothing is installed or proposed on this path, so the repo must be ready for it
            d = self._policy().push_eligible(r)
            if not d.allowed:
                raise PermissionError(f"{r}: {d.reason}")
            if not await self._pushes.covers(r):
                raise PermissionError(f"{r}: the Pusher App is not installed on it")

    async def begin(self, repos: list[str], caller: str, sandbox: bool = False) -> tuple[str, DeviceCode]:
        if not self._device_flow:
            raise PermissionError("onboarding runs on your own gh login: scripts/onboard.sh OWNER/REPO")
        repos = list(dict.fromkeys(r.lower() for r in repos))
        if not 1 <= len(repos) <= MAX_REPOS:
            raise PermissionError(f"onboard takes 1 to {MAX_REPOS} repos at a time")
        if self._paused():
            raise PermissionError("emergency stop is active")
        if sandbox:
            await self._sandbox_gate(repos)
        busy = {r for v in self._state.values() if v["state"] == "pending" for r in v["repos"]}
        if busy & set(repos):
            raise PermissionError(f"{min(busy & set(repos))} already has an onboarding approval open")
        dc = await self._w.device_start()
        rid = secrets.token_hex(4)
        self._state[rid] = {"repos": repos, "state": "pending", "reason": "", "results": {}, "pr": ""}
        for r in repos:
            self._audit.write("harden", request=rid, repo=r, state="started", caller=caller)
        if sandbox:
            self._codes[rid] = dc
            self._asked_rids.add(rid)
            self._asked.append(self._clock())
        self._flows[rid] = asyncio.create_task(self._finish(rid, repos, dc, sandbox))
        return rid, dc

    def pending_cards(self) -> dict:
        """The chat cards for open workspace requests, from validated values only (never sandbox text)."""
        cards = []
        for rid, dc in self._codes.items():
            repos = self._state[rid]["repos"]
            cards.append({
                "request": rid, "repo": repos[0], "repos": repos, "level": "onboard",
                "verification_uri": dc.verification_uri, "user_code": dc.user_code,
                "expires_at": int(self._clock() + APPROVAL_WINDOW),
                "card": {"title": f"Allow unattended `ta/**` pushes on {len(repos)} repo(s)",
                         "lines": [f"Repos: {', '.join(repos)}",
                                   "Writes the rulesets: agents get `ta/**` only; main, tags and other branches stay admin-only.",
                                   "No Apps are installed and no policy change is made.",
                                   f"Open {dc.verification_uri} and enter {dc.user_code}."]},
            })
        return {"pending": cards, "resolved": [{"request": k, "outcome": v} for k, v in self._done.items()]}

    def _close(self, rid: str, outcome: str) -> None:
        if self._codes.pop(rid, None) is not None:
            self._done[rid] = outcome
            while len(self._done) > 50:
                del self._done[next(iter(self._done))]

    def status(self, rid: str) -> dict | None:
        v = self._state.get(rid)
        return None if v is None else {"id": rid, **v}

    def sandbox_status(self, rid: str) -> dict | None:
        return self.status(rid) if rid in self._asked_rids else None

    @property
    def policy_repo(self) -> str:
        return self._policy_repo

    def feed(self) -> list[dict]:
        return [{"id": k, "text": t} for k, t in self._notices.items()]

    def _notice(self, nid: str, text: str) -> None:
        self._notices[nid] = re.sub(r"[^A-Za-z0-9 ._:/,()+'-]", "", text)[:300]
        while len(self._notices) > 20:
            del self._notices[next(iter(self._notices))]

    async def _finish(self, rid: str, repos: list[str], dc: DeviceCode, sandbox: bool = False) -> None:
        st = self._state[rid]
        try:
            user = await self._w.device_poll(dc, timeout=APPROVAL_WINDOW)
            ok: list[str] = []
            pr = ""
            try:
                if self._approvers and (await self._w.login(user)).lower() not in self._approvers:
                    raise GitHubError("approver-not-operator")
                for repo in repos:
                    good, text = await self._one(rid, repo, user, sandbox)
                    st["results"][repo] = text
                    if good:
                        ok.append(repo)
                if ok and not sandbox:
                    pr = await self._policy_pr(rid, user, ok)
            finally:
                for _ in range(3):  # ponytail: seconds of exposure, no ledger file; a crash here strands an 8h token (R29)
                    try:
                        await self._w.revoke_user(user)
                        break
                    except GitHubError:
                        await asyncio.sleep(1)
            if len(repos) == 1:
                text = st["results"][repos[0]]
                state, reason = ("done", text) if ok else ("failed", text.removeprefix("failed: "))
            else:
                state = "done" if ok else "failed"
                reason = f"{len(ok)} of {len(repos)} onboarded"
            reason += f"; {pr}" if pr else ""
            st.update(state=state, reason=reason)
            self._audit.write("harden", request=rid, repo=repos[0], state=state, reason=reason[:200])
            if ok:
                shown = ", ".join(ok[:8]) + (f" (+{len(ok) - 8} more)" if len(ok) > 8 else "")
                self._notice(rid, f"Onboarded for agent pushes: {shown}. {pr}")
        except GitHubError as e:
            self._fail(rid, repos, str(e))
        except asyncio.CancelledError:
            self._fail(rid, repos, "cancelled")
            raise
        except Exception:  # noqa: BLE001 - a background task must never die unseen
            self._fail(rid, repos, "internal-error")
        finally:
            self._flows.pop(rid, None)
            st = self._state[rid]
            self._close(rid, "approved" if st["state"] == "done" else (st["reason"] or "failed")[:60])

    async def _one(self, rid: str, repo: str, user: str, sandbox: bool = False) -> tuple[bool, str]:
        """One repo of a run: installs, rulesets, re-check. (rulesets written, one-line outcome); never raises GitHubError."""
        owner, name = repo.split("/", 1)
        tok, notes = None, []
        try:
            profile = self._policy().write.push.profile
            auto = self._auto_install and not sandbox
            if sandbox and not self._policy().push_eligible(repo).allowed:  # the policy may have changed while waiting
                raise GitHubError("policy-forbids")
            if await self._w.installed_on(user, owner, name) is False:
                if not auto:
                    raise GitHubError("admin-not-installed")
                await self._admin_install(rid, repo, user)
                notes.append("added to the Admin App")
            tok = await self._w.scoped(user, owner, name, ADMIN_PERMS)
            req = self._w.requester(tok)
            await ruleset.apply(req, repo, profile)
            # the Admin token can read the bypass lists the Pusher's cannot: its verdict is what later checks lean on
            self._pushes.attest(repo, ruleset.confined(profile, await ruleset.fetch(req, repo)) is None)
            if not await self._pushes.covers(repo):
                notes.append(await self._pusher_install(rid, repo, user, tok, req, profile, auto))
            why = await self._pushes.assess(repo)
            outcome = ("hardened" if why is None else f"applied, still not eligible: {why}") + \
                "".join(f"; {n}" for n in notes if n)
            self._audit.write("harden", request=rid, repo=repo, state="done", reason=outcome[:200])
            return True, outcome
        except GitHubError as e:
            self._audit.write("harden", request=rid, repo=repo, state="failed", reason=str(e)[:200])
            return False, f"failed: {e}"
        finally:
            if tok is not None:
                for _ in range(3):
                    try:
                        await self._w.revoke_user(tok)
                        break
                    except GitHubError:
                        await asyncio.sleep(1)

    async def apply_token(self, repos: list[str], token: str, caller: str = "operator") -> dict:
        """D21: onboard with the operator's own OAuth token (`gh auth token`, piped over the operator SSH).

        The same steps as the device-flow path, with a different token source: rulesets, read-back (an OAuth `repo`
        token sees the bypass lists the Pusher's cannot, so the verdict is attested here), the Pusher and Reader
        installs (only an OAuth token may make that call), one policy PR. The token lives in this call: it is never
        logged, audited, stored or put in an exception; it is the operator's own `gh` login, so it is not revoked.
        Seam: the broker's own OAuth flow calls this with its ephemeral token (and runs its flow-end after).
        """
        repos = list(dict.fromkeys(r.lower() for r in repos))
        if not 1 <= len(repos) <= MAX_REPOS:
            raise PermissionError(f"onboard takes 1 to {MAX_REPOS} repos at a time")
        if self._paused():
            raise PermissionError("emergency stop is active")
        user = await self._w.login(token)
        if self._approvers and user.lower() not in self._approvers:
            raise PermissionError("that token is not an operator login")
        rid = secrets.token_hex(4)
        st = self._state[rid] = {"repos": repos, "state": "pending", "reason": "", "results": {}, "pr": ""}
        ok: list[str] = []
        for repo in repos:
            self._audit.write("harden", request=rid, repo=repo, state="started", caller=caller)
            good, text = await self._one_token(rid, repo, token)
            st["results"][repo] = text
            if good:
                ok.append(repo)
        pr = await self._policy_pr(rid, token, ok, direct=True) if ok else ""
        state = "done" if ok else "failed"
        reason = (st["results"][repos[0]].removeprefix("failed: ") if len(repos) == 1 and not ok
                  else f"{len(ok)} of {len(repos)} onboarded") + (f"; {pr}" if pr else "")
        st.update(state=state, reason=reason)
        self._audit.write("harden", request=rid, repo=repos[0], state=state, reason=reason[:200])
        if ok:
            self._notice(rid, f"Onboarded for agent pushes: {', '.join(ok[:8])}" + (f" (+{len(ok) - 8} more)" if len(ok) > 8 else "") + f". {pr}")
        return {"id": rid, **st}

    async def _one_token(self, rid: str, repo: str, token: str) -> tuple[bool, str]:
        """One repo with an operator token: rulesets, read-back and attestation, installs. Never raises GitHubError."""
        owner = repo.split("/", 1)[0]
        try:
            profile = self._policy().write.push.profile
            req = self._w.requester(Token(token, 0.0, frozenset()))
            await ruleset.apply(req, repo, profile)
            why = ruleset.confined(profile, await ruleset.fetch(req, repo))
            self._pushes.attest(repo, why is None)
            notes = []
            if why:
                notes.append(f"Apps not installed: rulesets are not confined ({why})")
            else:
                rep = await self._w.repo_id(token, repo)
                if rep is None:
                    raise GitHubError("repo-not-found")
                for app, inst in (("Pusher", await self._pushes.installation(owner)),
                                  ("Reader", await self._reader_inst(owner) if self._reader_inst else None)):
                    if inst is None:
                        notes.append(f"{app} App is not installed on {owner}: install it from GitHub first")
                    elif inst.selection != "all":
                        if await self._w.add_repo(token, inst.id, rep):
                            self._audit.write("harden", request=rid, repo=repo, state="installed", reason=app.lower())
                        else:
                            self._audit.write("harden", request=rid, repo=repo, state="install-refused",
                                              reason=f"{app.lower()}: {getattr(self._w, 'last_add', '')}")
                            notes.append(f"{app} App: GitHub refused ({getattr(self._w, 'last_add', '')}), add {repo} yourself")
            left = await self._pushes.assess(repo)
            outcome = ("hardened" if left is None else f"applied, still not eligible: {left}") + "".join(f"; {n}" for n in notes)
            self._audit.write("harden", request=rid, repo=repo, state="done", reason=outcome[:200])
            return True, outcome
        except GitHubError as e:
            self._audit.write("harden", request=rid, repo=repo, state="failed", reason=str(e)[:200])
            return False, f"failed: {e}"

    async def _policy_pr(self, rid: str, user: str, repos: list[str], direct: bool = False) -> str:
        """One PR to the policy repo adding the repos to write.push.allow. Returns a note ("" if not configured)."""
        if not self._policy_repo:
            return ""
        pol, add, skip = self._policy(), [], []
        for r in repos:
            d = pol.push_eligible(r)
            if d.allowed:
                skip.append(f"{r} already allowed")
            elif d.reason.startswith("no write.push.allow"):
                add.append(r)
            else:
                skip.append(f"{r} {d.reason}")
        if not add:
            return "no policy change needed (" + "; ".join(skip) + ")"
        owner, name = self._policy_repo.split("/", 1)
        tok = None
        try:
            if direct:  # an operator OAuth token (D21): it cannot be narrowed, and needs no installation
                req = self._w.requester(Token(user, 0.0, frozenset()))
            else:
                if await self._w.installed_on(user, owner, name) is False:
                    if not self._auto_install:
                        return f"policy PR not opened: the Admin App is not installed on {self._policy_repo}"
                    await self._admin_install(rid, self._policy_repo, user)
                tok = await self._w.scoped(user, owner, name, {"contents": "write", "pull_requests": "write"})
                req = self._w.requester(tok)
            repo = self._policy_repo
            info = await req("GET", f"/repos/{repo}")
            base = str(info.json()["default_branch"])
            f = await req("GET", f"/repos/{repo}/contents/{self._policy_file}?ref={base}")
            doc = f.json()
            edited = policy_edit.add_allow(base64.b64decode(doc["content"]).decode(), add)
            if edited is None:
                return f"policy PR not opened: {self._policy_file} has no editable write.push.allow list; add {', '.join(add)}"
            sha = (await req("GET", f"/repos/{repo}/git/ref/heads/{base}")).json()["object"]["sha"]
            branch = f"onboard/{add[0].replace('/', '-')}-{rid}" if len(add) == 1 else f"onboard/bulk-{rid}"
            if (await req("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})).status_code != 201:
                raise GitHubError("github-refused")
            put = await req("PUT", f"/repos/{repo}/contents/{self._policy_file}", json={
                "message": f"Onboard {len(add)} repo(s) for agent pushes", "branch": branch, "sha": doc["sha"],
                "content": base64.b64encode(edited.encode()).decode()})
            body = "Adds to `write.push.allow` (merging is the approval):\n\n" + "\n".join(f"- {r}" for r in add)
            pr = await req("POST", f"/repos/{repo}/pulls", json={
                "title": f"Onboard for agent pushes: {', '.join(add[:3])}" + (" ..." if len(add) > 3 else ""),
                "head": branch, "base": base, "body": body})
            if put.status_code not in (200, 201) or pr.status_code != 201:
                raise GitHubError("github-refused")
            url = f"https://github.com/{repo}/pull/{int(pr.json()['number'])}"  # built here, not taken from the answer
            self._state[rid]["pr"] = url
            self._audit.write("harden", request=rid, repo=add[0], state="policy-pr", reason=url[:200])
            return f"policy PR: {url} (merge it to allow pushes)"
        except (GitHubError, KeyError, ValueError, TypeError):
            return f"policy PR not opened: add {', '.join(add)} to write.push.allow yourself"
        finally:
            if tok is not None:
                with contextlib.suppress(GitHubError):
                    await self._w.revoke_user(tok)

    async def _admin_install(self, rid: str, repo: str, user: str) -> None:
        """Add the repo to the Admin installation (before narrowing: the exchange needs it installed)."""
        owner = repo.split("/", 1)[0]
        inst = await self._w.installation_of(user, owner)
        if inst is None:
            raise GitHubError("admin-not-installed")  # the Admin App has no installation on the account at all
        if inst[1] == "all":
            return
        rep = await self._w.repo_id(user, repo) or (await self._lookup(repo) if self._lookup else None)
        if rep is None or not await self._w.add_repo(user, inst[0], rep):
            why = "repo id not found" if rep is None else getattr(self._w, "last_add", "")
            self._audit.write("harden", request=rid, repo=repo, state="install-refused", reason=f"admin: {why}")
            raise GitHubError(f"admin-install-refused ({why}): add {repo} to the Admin App installation by hand "
                              "(GitHub: Settings > Applications > the Admin App > Configure), then run onboard again")
        self._audit.write("harden", request=rid, repo=repo, state="installed", reason="admin")

    async def _pusher_install(self, rid, repo, user, tok, req, profile, auto) -> str:
        """Last step, and only for a repo whose rulesets re-read as confined: add it to the Pusher installation.
        Never raises; the note says what the operator still has to do."""
        owner = repo.split("/", 1)[0]
        hint = f"install the Pusher App on {repo} (GitHub: Settings > Applications)"
        if not auto:
            return f"Pusher not installed: {hint} (auto_install is off)"
        why = ruleset.confined(profile, await ruleset.fetch(req, repo))
        if why:
            return f"Pusher not installed: rulesets are not confined ({why})"
        inst = await self._pushes.installation(owner)
        rep = await self._w.repo_id(tok.value, repo)
        if inst is None or rep is None or (inst.selection != "all" and not await self._w.add_repo(user, inst.id, rep)):
            why = ("Pusher not installed on the account" if inst is None else "repo id not found" if rep is None
                   else getattr(self._w, "last_add", ""))
            self._audit.write("harden", request=rid, repo=repo, state="install-refused", reason=f"pusher: {why}")
            return f"Pusher not installed: {hint}"
        self._audit.write("harden", request=rid, repo=repo, state="installed", reason="pusher")
        return "added to the Pusher App"

    def _fail(self, rid: str, repos: list[str], reason: str) -> None:
        self._state[rid].update(state="failed", reason=reason)
        self._audit.write("harden", request=rid, repo=repos[0], state="failed", reason=reason)

    async def cancel_all(self) -> None:
        for t in list(self._flows.values()):
            t.cancel()
        with contextlib.suppress(Exception):
            await asyncio.gather(*self._flows.values(), return_exceptions=True)
        for rid, v in self._state.items():  # a flow cancelled before it ran never reports itself
            if v["state"] == "pending":
                self._fail(rid, v["repos"], "cancelled")
