"""The gate's side of GitHub: short-lived one-repo Pusher tokens, fetch into the cache, and the push (G3, G4).

A token is minted for one repo, used for one operation and revoked. The ref commands a client sent are never
forwarded: `push` builds its own refspec from names the validator accepted, with a compare-and-swap on the old value.
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

from terracotta_general.gate.gitrun import Result, auth_config, config_env, git
from terracotta_general.gate.validator import RefUpdate
from terracotta_general.github import App, GitHubError, Token
from terracotta_general.pushes import CHECK_PERMS, PUSH_PERMS

PRIVATE_TTL = 300.0


class Upstream:
    def __init__(self, app: App, remote: Callable[[str], str] = lambda repo: f"https://github.com/{repo}.git",
                 clock: Callable[[], float] = time.time):
        self._app, self._remote, self._clock = app, remote, clock
        self._info: dict[str, tuple[float, bool, str | None]] = {}  # repo -> (expires, private, default branch)

    @asynccontextmanager
    async def token(self, repo: str, perms: Mapping[str, str]) -> AsyncIterator[Token]:
        inst = await self._app.installation_for_repo(repo)
        tok = await self._app.installation_token(inst, [repo.split("/", 1)[1]], dict(perms))
        try:
            yield tok
        finally:
            with contextlib.suppress(GitHubError):
                await self._app.revoke(tok)

    async def _repo_info(self, repo: str, tok: Token) -> tuple[bool, str | None]:
        hit = self._info.get(repo)
        if hit and hit[0] > self._clock():
            return hit[1], hit[2]
        try:
            r = await self._app.requester(tok)("GET", f"/repos/{repo}")
            body = r.json() if r.status_code == 200 else {}
            private, default = body.get("private") is True, body.get("default_branch")
            default = default if isinstance(default, str) and default else None
        except (GitHubError, ValueError, AttributeError):
            private, default = False, None
        self._info[repo] = (self._clock() + PRIVATE_TTL, private, default)
        return private, default

    async def is_private(self, repo: str, tok: Token) -> bool:
        """Is `repo` private, per GitHub now (cached 5 min)? Anything unclear counts as not private."""
        return (await self._repo_info(repo, tok))[0]

    async def default_branch(self, repo: str) -> str | None:
        """The repo's live default branch (cached 5 min), or None when GitHub cannot say: callers fail closed."""
        async with self.token(repo, CHECK_PERMS) as tok:
            return (await self._repo_info(repo, tok))[1]

    def api(self, tok: Token) -> Callable[..., Any]:
        """GitHub API calls with `tok` bound: (method, path, **kw) -> response."""
        return cast("Callable[..., Any]", self._app.requester(tok))

    async def refresh(self, repo: str, cache_dir: Path, shallow: bool = True) -> Result:
        """Bring the cache's branches up to date. Shallow (tips only) unless the repo has a path scope or protected refs: the
        per-commit checks and the fast-forward test need real ancestry, and a depth-1 tip looks like a root commit (G16)."""
        depth = ["--depth=1"] if shallow else (["--unshallow"] if (cache_dir / "shallow").exists() else [])
        async with self.token(repo, CHECK_PERMS) as tok:
            return await git("-C", str(cache_dir), "fetch", "--quiet", "--no-tags", "--prune", *depth,
                             self._remote(repo), "+refs/heads/*:refs/heads/*", env=config_env(auth_config(tok.value)))

    async def push(self, repo: str, cache_dir: Path, updates: Sequence[RefUpdate], objects_env: Mapping[str, str]) -> Result:
        """Push validated updates, all or nothing, each guarded by the value the client saw. Objects may sit in
        the receive quarantine (`objects_env`). No `+` on the refspec: it would switch the lease off; the lease
        itself allows a forced update of a ref that still has the value the client saw."""
        z = {"0" * 40, "0" * 64}
        args = ["push", "--quiet", "--atomic"]
        for u in updates:
            args.append(f"--force-with-lease={u.ref}:{'' if u.old in z else u.old}")
        args.append(self._remote(repo))
        args += [f":{u.ref}" if u.deletes else f"{u.new}:{u.ref}" for u in updates]
        async with self.token(repo, PUSH_PERMS) as tok:
            env = {"GIT_DIR": str(cache_dir), **objects_env, **config_env(auth_config(tok.value))}
            return await git(*args, env=env)
