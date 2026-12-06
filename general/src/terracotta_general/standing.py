"""Standing read: always-on read tokens for exactly the repos the policy allowlist matches."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError, Token
from terracotta_general.ledger import Ledger, key_for
from terracotta_general.policy import Installed, Policy

READ_PERMS = {"contents": "read", "metadata": "read"}
LISTING_PERMS = {"metadata": "read"}
MAX_REPOS_PER_TOKEN = 500
REFRESH_BEFORE = 600  # seconds before expiry
RESCAN = 120.0  # seconds between looks at the installations while policy implies access from them


class StandingRead:
    def __init__(self, app: App, policy: Callable[[], Policy], audit: AuditLog,
                 clock: Callable[[], float] = time.time,
                 paused: Callable[[], bool] = lambda: False, ledger: Ledger | None = None,
                 installed: Installed | None = None):
        self._app, self._policy, self._audit, self._clock, self._paused = app, policy, audit, clock, paused
        self.installed = installed or Installed()  # what `implied` policy is checked against
        self._ledger = ledger or Ledger(None, app, audit, clock)
        self._by_repo: dict[str, Token] = {}

    def token_for(self, repo: str) -> Token | None:
        t = self._by_repo.get(repo.lower())
        if not (t and t.expires_at > self._clock()):
            return None
        # policy is checked when serving too: a denied repo is never served, whatever the refresh state
        return t if self._policy().decide(repo, "standing").allowed else None

    async def _keep(self, token: Token) -> Token:
        try:
            self._ledger.add(token)
        except OSError:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(token)
            raise GitHubError("read-token-not-kept") from None
        return token

    def repos(self) -> list[str]:
        return sorted(self._by_repo)

    def next_refresh_in(self) -> float:
        """Seconds until the soonest token needs refreshing (0 if nothing is held)."""
        if not self._by_repo:
            return 0.0
        soonest = min(t.expires_at for t in self._by_repo.values())
        return max(0.0, soonest - REFRESH_BEFORE - self._clock())

    async def refresh(self) -> None:
        """Resolve the allowlist against each installation and mint narrowed read tokens."""
        fresh = Installed()
        policy = self._policy().bind(fresh)  # sees this scan's installations as they are listed
        new: dict[str, Token] = {}
        try:
            for inst in await self._app.installations():
                # A metadata-only token lets us list the installation's repos; it is revoked at once.
                lister = await self._keep(await self._app.installation_token(inst.id, None, LISTING_PERMS))
                try:
                    names = await self._app.list_repos(lister)
                finally:
                    await self._ledger.release(key_for(lister))  # a failure stays queued in the ledger
                fresh.repos |= {f"{inst.login}/{n}".lower() for n in names}
                fresh.selection[inst.login] = inst.selection
                allowed = sorted(
                    n for n in names if policy.decide(f"{inst.login}/{n}", "standing").allowed)
                for i in range(0, len(allowed), MAX_REPOS_PER_TOKEN):
                    chunk = allowed[i:i + MAX_REPOS_PER_TOKEN]
                    held = {id(t): t for t in (self._by_repo.get(f"{inst.login}/{n}".lower()) for n in chunk)}
                    tok = next(iter(held.values())) if len(held) == 1 else None
                    if tok is not None and tok.repos == frozenset(n.lower() for n in chunk) \
                            and tok.expires_at - self._clock() > REFRESH_BEFORE:
                        pass  # the same repos on a token with time left: no new mint on a rescan
                    else:
                        tok = await self._keep(await self._app.installation_token(inst.id, chunk, READ_PERMS))
                    for n in chunk:
                        new[f"{inst.login}/{n}".lower()] = tok
        except BaseException:
            for t in {id(t): t for t in new.values()}.values():  # minted but never adopted
                await self._ledger.release(key_for(t))
            raise
        if fresh.selection != self.installed.selection:
            self._audit.write("installations", reason=", ".join(f"{k}={v}" for k, v in sorted(fresh.selection.items()))[:200])
        self.installed.repos, self.installed.selection = fresh.repos, fresh.selection
        old = {id(t): t for t in self._by_repo.values()}
        self._by_repo = new
        for t in old.values():  # superseded tokens die now rather than at expiry
            if all(t is not n for n in new.values()):
                await self._ledger.release(key_for(t))

    async def drop_all(self) -> None:
        """Revoke and forget every standing token (emergency stop)."""
        old, self._by_repo = {id(t): t for t in self._by_repo.values()}, {}
        for t in old.values():
            await self._ledger.release(key_for(t))

    async def run(self, retry: float = 60.0) -> None:
        while True:
            if self._paused():
                await asyncio.sleep(retry)
                continue
            try:
                await self.refresh()
                delay = max(30.0, self.next_refresh_in())
                if self._policy().read.implied or self._policy().write.implied:
                    delay = min(delay, RESCAN)  # a newly installed repo should show up within minutes
            except GitHubError as e:
                self._audit.write("refused", level="standing", reason=str(e))
                delay = retry
            await asyncio.sleep(delay)
