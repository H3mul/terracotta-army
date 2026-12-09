"""Read tokens: one-repo Reader App tokens, minted when git asks and cached per repo for the policy's `read.ttl`.

Membership decides (`PolicySet.decide_read`); there is no pool and no grant. Every token is listed in the ledger until GitHub
confirms its revoke, so a crash cannot strand a live one (invariant I10).
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass, replace

from terracotta_general.audit import AuditLog
from terracotta_general.github import CI_READ, READ_PERMS, App, GitHubError, Token
from terracotta_general.ledger import Ledger
from terracotta_general.policy import Decision
from terracotta_general.policy_tree.policyset import PolicySet


@dataclass
class _Held:
    token: Token
    key: str  # ledger key
    ends: float  # when this broker stops serving it: minted + `read.ttl`, never past the token's own expiry


class ReadTokens:
    def __init__(self, app: App, policy: Callable[[], PolicySet], audit: AuditLog, ledger: Ledger,
                 paused: Callable[[], bool] = lambda: False, clock: Callable[[], float] = time.time):
        self._app, self._policy, self._audit, self._ledger, self._paused, self._clock = app, policy, audit, ledger, paused, clock
        self._held: dict[str, _Held] = {}
        self._lock = asyncio.Lock()  # one mint at a time: a burst of git requests for one repo mints once

    def decide(self, repo: str) -> Decision:
        return self._policy().decide_read(repo)

    async def token_for(self, repo: str) -> Token | None:
        """A live read token for a member that may be read, else None (git then falls through to anonymous)."""
        repo = repo.lower()
        if self._paused() or not (d := self.decide(repo)).allowed:
            return None
        assert d.ttl is not None
        async with self._lock:
            h = self._held.get(repo)
            if h and h.ends > self._clock():
                return replace(h.token, expires_at=h.ends)  # the caller sees the policy's ttl, not the token's longer life
            if h:
                await self._drop(repo)
            pol = self._policy()
            perms = {**READ_PERMS, **(CI_READ if pol.ci_read(repo) else {})}
            try:
                inst = await self._app.installation_for_repo(repo)
                tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], perms)
            except GitHubError as e:
                self._audit.write("refused", repo=repo, level="read", reason=str(e)[:200])
                return None
            try:
                key = self._ledger.add(tok)
            except OSError:
                with contextlib.suppress(GitHubError):
                    await self._app.revoke(tok)
                self._audit.write("refused", repo=repo, level="read", reason="read-token-not-kept")
                return None
            h = self._held[repo] = _Held(tok, key, min(tok.expires_at, self._clock() + d.ttl))
            self._audit.write("grant", repo=repo, level="read", ttl=d.ttl, expires=int(h.ends))
            return replace(tok, expires_at=h.ends)

    async def _drop(self, repo: str) -> None:
        if h := self._held.pop(repo, None):
            await self._ledger.release(h.key)  # a failed revoke stays queued in the ledger, never lost

    async def revoke(self, repo: str, caller: str = "operator") -> int:
        async with self._lock:
            had = repo.lower() in self._held
            await self._drop(repo.lower())
        if had:
            self._audit.write("revoke", repo=repo.lower(), level="read", caller=caller)
        return int(had)

    async def revoke_all(self, caller: str = "operator") -> int:
        n = sum([await self.revoke(r, caller) for r in list(self._held)])
        await self._ledger.sweep(force=True)
        return n

    def pending(self) -> int:
        """Read tokens that exist at GitHub and are not yet confirmed revoked."""
        return self._ledger.pending()

    def repos(self) -> list[str]:
        return sorted(self._held)

    async def sweep(self) -> None:
        """Release tokens past their ttl or whose repo policy no longer lets be read, and retry earlier failures."""
        async with self._lock:
            for repo, h in list(self._held.items()):
                if h.ends <= self._clock() or not self.decide(repo).allowed:
                    await self._drop(repo)
                    self._audit.write("expire", repo=repo, level="read")
        await self._ledger.sweep()

    async def run(self, every: float = 30.0) -> None:
        while True:
            try:
                await self.sweep()
            except GitHubError as e:
                self._audit.write("refused", level="read", reason=str(e))
            await asyncio.sleep(every)
