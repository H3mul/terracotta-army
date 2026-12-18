"""Read and standing tokens that exist at GitHub and are not yet confirmed revoked.

A token is forgotten only after GitHub confirms its revoke, so a failed call is retried rather than
lost. The ledger is a 0600 file beside the state file (the write tier keeps its own, same shape), so
tokens a crashed or restarted broker left behind are revoked before it serves anything (invariant I10).
Serving stops the moment a grant ends; the ledger only guarantees the token behind it dies too.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import time
from collections.abc import Callable

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError, Token

RETRY_BASE, RETRY_MAX = 30.0, 300.0  # seconds between revoke attempts, doubling
EXPIRED_GRACE = 120.0  # seconds past GitHub's expires_at before our clock calls a token dead (skew margin)


def key_for(token: Token) -> str:
    return "t:" + hashlib.sha256(token.value.encode()).hexdigest()[:16]


class Ledger:
    def __init__(self, path: str | None, app: App, audit: AuditLog, clock: Callable[[], float] = time.time):
        self._path = pathlib.Path(path) if path else None  # None: in memory only (tests)
        self._app, self._audit, self._clock = app, audit, clock
        self._held: dict[str, Token] = {}
        self._due: dict[str, tuple[int, float]] = {}  # key -> (attempts, next try) once released
        try:
            raw = json.loads(self._path.read_text()) if self._path else {}
            self._held = {k: Token(v["token"], float(v["expires_at"]), frozenset()) for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (ValueError, KeyError, TypeError, AttributeError) as e:  # never silently forget tokens
            raise SystemExit(f"read token file {self._path} is unreadable: {e.__class__.__name__}") from None
        self._due = {k: (0, 0.0) for k in self._held}  # leftovers from a previous run: nothing owns them

    def add(self, token: Token, key: str | None = None) -> str:
        """Record a minted token. Raises OSError if it cannot be kept (the caller must then revoke it)."""
        key = key or key_for(token)
        self._held[key] = token
        try:
            self._save()
        except OSError:
            self._held.pop(key, None)
            raise
        return key

    def pending(self) -> int:
        return len(self._due)

    async def release(self, key: str, force: bool = True) -> bool:
        """Revoke at GitHub and forget on confirmation. True if the token is gone."""
        tok = self._held.get(key)
        if tok is None:
            return True
        if self._expired(tok):  # GitHub already killed it (and answers 401 to a revoke): nothing left to confirm
            self._forget(key)
            self._audit.write("expire", level="read", reason="ledger-token-expired")
            return True
        attempts, due = self._due.setdefault(key, (0, 0.0))
        if not force and self._clock() < due:
            return False
        try:
            await self._app.revoke(tok)
        except GitHubError:
            self._due[key] = (attempts + 1, self._clock() + min(RETRY_BASE * 2 ** attempts, RETRY_MAX))
            self._audit.write("refused", level="read", reason="read-token-revoke-pending")
            return False
        self._forget(key)
        return True

    def _expired(self, tok: Token) -> bool:
        return tok.expires_at + EXPIRED_GRACE <= self._clock()

    def _forget(self, key: str) -> None:
        self._held.pop(key, None)
        self._due.pop(key, None)
        try:
            self._save()
        except OSError:  # a stale entry is only revoked again later (a 404 counts as done)
            pass

    async def sweep(self, force: bool = False) -> None:
        """Retry earlier failures, and drop every token past its expiry (held or not) so the file only keeps live ones."""
        for key in [k for k, t in self._held.items() if k in self._due or self._expired(t)]:
            await self.release(key, force)

    def _save(self) -> None:
        if self._path is None:
            return
        body = {k: {"token": t.value, "expires_at": t.expires_at} for k, t in self._held.items()}
        tmp = self._path.with_suffix(".tmp")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(body, f)
        os.replace(tmp, self._path)
