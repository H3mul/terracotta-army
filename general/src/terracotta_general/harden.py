"""`harden`: apply the confinement rulesets to a repo, through the Admin App and a fresh operator login.

Operator-initiated only (the admin socket; the sandbox API has no route here). The Admin App has no key:
the operator approves a device code, the user token is narrowed to administration on that one repo, the
rulesets are written, the token is revoked at once, and the result is re-read through the Pusher App.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
from collections.abc import Awaitable, Callable

from terracotta_general import ruleset
from terracotta_general.audit import AuditLog
from terracotta_general.github import DeviceCode, GitHubError, Writer
from terracotta_general.policy import Policy
from terracotta_general.pushes import PushGrants
from terracotta_general.requests import APPROVAL_WINDOW

ADMIN_PERMS = {"administration": "write"}


class Hardens:
    def __init__(self, writer: Writer, pushes: PushGrants, policy: Callable[[], Policy], audit: AuditLog,
                 paused: Callable[[], bool] = lambda: False, approvers: tuple[str, ...] = (),
                 clock: Callable[[], float] = time.time,
                 lookup: Callable[[str], Awaitable[int | None]] | None = None):
        self._w, self._pushes, self._policy, self._audit, self._paused = writer, pushes, policy, audit, paused
        self._approvers = frozenset(a.lower() for a in approvers)
        self._clock = clock
        self._lookup = lookup  # a repo's numeric id through an App that already sees it (the Reader, the Pusher)
        self._flows: dict[str, asyncio.Task] = {}
        self._state: dict[str, dict] = {}  # request id -> {repo, state, reason}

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
                "auto_install": pol.write.push.auto_install, "pusher_installed": await self._pushes.covers(repo)}

    async def begin(self, repo: str, caller: str) -> tuple[str, DeviceCode]:
        if self._paused():
            raise PermissionError("emergency stop is active")
        if any(v["repo"] == repo and v["state"] == "pending" for v in self._state.values()):
            raise PermissionError(f"{repo} already has a harden approval open")
        dc = await self._w.device_start()
        rid = secrets.token_hex(4)
        self._state[rid] = {"repo": repo, "state": "pending", "reason": ""}
        self._audit.write("harden", request=rid, repo=repo, state="started", caller=caller)
        self._flows[rid] = asyncio.create_task(self._finish(rid, repo, dc, caller))
        return rid, dc

    def status(self, rid: str) -> dict | None:
        v = self._state.get(rid)
        return None if v is None else {"id": rid, **v}

    async def _finish(self, rid: str, repo: str, dc: DeviceCode, caller: str) -> None:
        owner, name = repo.split("/", 1)
        try:
            user = await self._w.device_poll(dc, timeout=APPROVAL_WINDOW)
            tok, notes = None, []
            try:
                if self._approvers and (await self._w.login(user)).lower() not in self._approvers:
                    raise GitHubError("approver-not-operator")
                profile = self._policy().write.push.profile
                auto = self._policy().write.push.auto_install
                if await self._w.installed_on(user, owner, name) is False:
                    if not auto:
                        raise GitHubError("admin-not-installed")
                    await self._admin_install(rid, repo, user)
                    notes.append("added to the Admin App")
                tok = await self._w.scoped(user, owner, name, ADMIN_PERMS)
                req = self._w.requester(tok)
                await ruleset.apply(req, repo, profile)
                if not await self._pushes.covers(repo):
                    notes.append(await self._pusher_install(rid, repo, user, tok, req, profile, auto))
            finally:
                # ponytail: seconds of exposure and no ledger file; a crash here strands an 8h token (R29)
                for t in (tok, user):
                    if t is not None:
                        for _ in range(3):
                            try:
                                await self._w.revoke_user(t)
                                break
                            except GitHubError:
                                await asyncio.sleep(1)
            why = await self._pushes.assess(repo)
            outcome = ("hardened" if why is None else f"applied, still not eligible: {why}") + \
                "".join(f"; {n}" for n in notes if n)
            self._state[rid].update(state="done", reason=outcome)
            self._audit.write("harden", request=rid, repo=repo, state="done", reason=outcome[:200])
        except GitHubError as e:
            self._fail(rid, repo, str(e))
        except asyncio.CancelledError:
            self._fail(rid, repo, "cancelled")
            raise
        except Exception:  # noqa: BLE001 - a background task must never die unseen
            self._fail(rid, repo, "internal-error")
        finally:
            self._flows.pop(rid, None)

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
            self._audit.write("harden", request=rid, repo=repo, state="install-refused", reason="admin")
            raise GitHubError("admin-install-refused")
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
            self._audit.write("harden", request=rid, repo=repo, state="install-refused", reason="pusher")
            return f"Pusher not installed: {hint}"
        self._audit.write("harden", request=rid, repo=repo, state="installed", reason="pusher")
        return "added to the Pusher App"

    def _fail(self, rid: str, repo: str, reason: str) -> None:
        self._state[rid].update(state="failed", reason=reason)
        self._audit.write("harden", request=rid, repo=repo, state="failed", reason=reason)

    async def cancel_all(self) -> None:
        for t in list(self._flows.values()):
            t.cancel()
        with contextlib.suppress(Exception):
            await asyncio.gather(*self._flows.values(), return_exceptions=True)
        for rid, v in self._state.items():  # a flow cancelled before it ran never reports itself
            if v["state"] == "pending":
                self._fail(rid, v["repo"], "cancelled")
