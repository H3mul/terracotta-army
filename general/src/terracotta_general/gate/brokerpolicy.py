"""The gate follows the broker (ta-release-v0-2-6 D5): the policy comes from `GET /s/v1/policy` and the gate's counters go back with
`POST /s/v1/report`, both with the gate's ServiceAccount token. The broker has verified the release already; the gate verifies the
manifest and checksums again with the same `PolicySource`, and keeps the last good policy on its volume.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from terracotta_general import CONTRACT_VERSION
from terracotta_general.policy_tree.source import (
    PUBLISHER,
    Asset,
    BadRelease,
    Release,
    ReleaseApiError,
)

POLL = 60.0


class BrokerReleaseApi:
    """`ReleaseApi` over the broker. The broker names one release at a time, so `by_tag` (a pin) is refused: there is one pin, on the broker."""

    def __init__(self, base: str, token_path: str, client: httpx.AsyncClient):
        self._base, self._token, self._client = base.rstrip("/"), Path(token_path), client
        self._got: dict[str, Any] = {}

    async def _call(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            headers = {"Authorization": f"Bearer {self._token.read_text().strip()}", "X-Contract-Version": str(CONTRACT_VERSION), **kw.pop("headers", {})}
            return await self._client.request(method, self._base + path, headers=headers, **kw)
        except (OSError, httpx.HTTPError) as e:
            raise ReleaseApiError(e.__class__.__name__) from None

    async def latest(self, etag: str | None) -> tuple[Release | None, str | None]:
        r = await self._call("GET", "/s/v1/policy", headers={"If-None-Match": etag} if etag else {})
        if r.status_code == 304:
            return None, etag
        if r.status_code != 200:
            raise ReleaseApiError(f"broker status {r.status_code}")
        try:
            j = r.json()
            tag = str(j["version"])
            self._got = {f"policy-{tag}.tar.gz": base64.b64decode(j["asset"], validate=True), "manifest.json": str(j["manifest"]).encode()}
        except (KeyError, ValueError, TypeError):
            raise ReleaseApiError("malformed policy bundle") from None
        # the broker verified author, draft state and main-ness; the gate trusts it for those and re-checks manifest and checksums
        return Release(tag, PUBLISHER, False, tuple(Asset(i, n) for i, n in enumerate(self._got, 1))), r.headers.get("etag")

    async def by_tag(self, tag: str) -> Release:
        raise ReleaseApiError("the gate has no pin; the broker names the release")

    async def on_main(self, sha: str) -> bool:
        return True

    async def download(self, asset: Asset, cap: int) -> bytes:
        data: bytes = self._got.get(asset.name, b"")
        if len(data) > cap:
            raise BadRelease(f"{asset.name} is larger than {cap} bytes")
        return data

    async def report(self, counters: dict[str, Any]) -> None:
        r = await self._call("POST", "/s/v1/report", content=json.dumps({k: counters[k] for k in ("at", "repos", "oldest")}),
                             headers={"Content-Type": "application/json"})
        if r.status_code != 200:
            raise ReleaseApiError(f"broker status {r.status_code}")


async def report_loop(api: BrokerReleaseApi, counters: Callable[[], dict[str, Any]], sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep) -> None:
    """The gate's counters to the broker once a poll; a failed report is simply the next one (the broker shows `unknown` when stale)."""
    while True:
        try:
            await api.report(counters())
        except ReleaseApiError:
            pass
        await sleep(POLL)


