"""How the daemons read ta-policy's releases: a Reader token scoped to the policy repo, minted when the last one is near its end."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from terracotta_general.github import HEADERS, App, Token

READ = {"contents": "read"}


def release_getter(app: App, repo: str, http: httpx.AsyncClient, base: str, clock: Callable[[], float] = time.time) -> Callable[..., Awaitable[Any]]:
    """`get(path, headers)` for `GitHubReleaseApi`. The first hop carries the token; an asset's redirect to storage is a signed URL and carries none."""
    tok: Token | None = None

    async def token() -> Token:
        nonlocal tok
        if tok is None or tok.expires_at - clock() < 120:
            tok = await app.installation_token(await app.installation_for_repo(repo), [repo.split("/", 1)[1]], READ)
        return tok

    async def get(path: str, headers: dict[str, str]) -> httpx.Response:
        r = await http.get(base + path, headers={**HEADERS, **headers, "Authorization": f"Bearer {(await token()).value}"}, follow_redirects=False)
        if r.is_redirect:
            r = await http.get(r.headers["location"], headers=headers, follow_redirects=True)
        return r

    return get
