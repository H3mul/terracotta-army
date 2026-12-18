"""Post the broker's pending-approval cards to Mattermost, and edit each post when it resolves.

Outbound only: the controller reads `GET /c/v1/pending` from the broker (authenticated with its own
projected ServiceAccount token) and writes to Mattermost with a bot token. It has no inbound
endpoint, so nothing here can approve anything; the approval is the operator's GitHub login. It
holds no GitHub credential. Card text comes from the broker's validated fields and is posted as is.
State is in memory: after a restart an open card is posted again, which only costs a duplicate.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

POLL = 2.0  # seconds between looks at the broker


@dataclass(frozen=True)
class Config:
    broker: str
    token_path: str
    mm_url: str
    mm_token_path: str
    channel: str  # the approvals channel's name (the bot must be a member), or `id:<channel id>`
    team: str = ""  # team name, only to tell apart same-named channels in several of the bot's teams
    state_path: str = ""  # where the notice post ids are kept across a restart (TC_STATE_PATH); empty: memory only

    @classmethod
    def from_env(cls, env: os._Environ[str] | dict[str, str]) -> Config:
        need = ("TC_BROKER", "TC_TOKEN_PATH", "TC_MM_URL", "TC_MM_TOKEN_PATH", "TC_MM_CHANNEL")
        missing = [k for k in need if not env.get(k)]
        if missing:
            raise SystemExit(f"missing required environment: {', '.join(missing)}")
        return cls(env["TC_BROKER"].rstrip("/"), env["TC_TOKEN_PATH"], env["TC_MM_URL"].rstrip("/"),
                   env["TC_MM_TOKEN_PATH"], env["TC_MM_CHANNEL"], env.get("TC_MM_TEAM", ""), env.get("TC_STATE_PATH", ""))


def render(card: dict) -> str:
    c = card["card"]
    lines = "\n".join(f"- {x}" for x in c["lines"])
    return (f":lock: **{c['title']}**\n{lines}\n"
            f"Code in the next message · request `{card['request']}`")


def render_done(card_text: str, outcome: str) -> str:
    mark = ":white_check_mark: Approved" if outcome == "approved" else f":x: Not granted ({outcome})"
    return f"{mark}\n~~{card_text}~~"


class Outbox:
    def __init__(self, cfg: Config, http: httpx.AsyncClient,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep):
        self.cfg, self._http, self._sleep = cfg, http, sleep
        # request id -> [card post id, card text, code post id]; "" once resolved / not yet posted
        self._posts: dict[str, list[str]] = {}
        self._channel_id = cfg.channel.removeprefix("id:") if cfg.channel.startswith("id:") else ""
        self._named: dict[str, str] = {}  # per-project channel name -> id, looked up once
        # notice id -> [post id, text]: one post per notice, edited when the broker's text for the id changes, deleted when the broker says
        # it is gone; "" as the post id once deleted. Kept in `cfg.state_path` so a restart neither repeats nor orphans a post.
        self._noticed: dict[str, list[str]] = {}
        try:
            self._noticed = json.loads(pathlib.Path(cfg.state_path).read_text()) if cfg.state_path else {}
        except (OSError, ValueError):
            pass

    def _read(self, path: str) -> str:
        return pathlib.Path(path).read_text().strip()

    async def _pending(self) -> dict:
        r = await self._http.get(f"{self.cfg.broker}/c/v1/pending", headers={
            "Authorization": f"Bearer {self._read(self.cfg.token_path)}", "X-Contract-Version": "1"})
        r.raise_for_status()
        return r.json()

    async def _mm(self, method: str, path: str, **kw) -> dict:
        r = await self._http.request(method, f"{self.cfg.mm_url}/api/v4{path}", headers={
            "Authorization": f"Bearer {self._read(self.cfg.mm_token_path)}"}, **kw)
        r.raise_for_status()
        return r.json()

    async def _lookup(self, name: str) -> str:
        found = []
        for team in await self._mm("GET", "/users/me/teams"):
            if self.cfg.team and team["name"] != self.cfg.team:
                continue
            r = await self._http.get(
                f"{self.cfg.mm_url}/api/v4/teams/{team['id']}/channels/name/{name}",
                headers={"Authorization": f"Bearer {self._read(self.cfg.mm_token_path)}"})
            if r.status_code == 200:
                found.append(r.json()["id"])
        if len(found) != 1:
            raise ValueError(f"channel {name!r}: {len(found)} matches in the bot's teams "
                             "(is the bot a member? set TC_MM_TEAM if several teams share the name)")
        return found[0]

    async def _channel(self) -> str:
        """The channel id for the configured name, looked up once through the bot's own teams."""
        if not self._channel_id:
            self._channel_id = await self._lookup(self.cfg.channel)
        return self._channel_id

    async def _project_channel(self, name: str) -> str:
        """A project's own channel (named by the broker's policy); the default one if it cannot be found."""
        if name not in self._named:
            try:
                self._named[name] = await self._lookup(name)
            except ValueError as e:
                print(f"controller: {e}", file=sys.stderr)
                return await self._channel()  # not cached: a later membership fix takes effect
        return self._named[name]

    async def once(self) -> None:
        feed = await self._pending()
        for card in feed["pending"]:
            rid = card["request"]
            if rid not in self._posts:
                text = render(card)
                post = await self._mm("POST", "/posts", json={"channel_id": await self._channel(), "message": text})
                self._posts[rid] = [post["id"], text, ""]
            if not self._posts[rid][2]:  # the code on its own, so one tap copies it (a retry fills a gap)
                code = await self._mm("POST", "/posts",
                                      json={"channel_id": await self._channel(), "message": card["user_code"]})
                self._posts[rid][2] = code["id"]
        for note in feed.get("notices", []):
            nid, text, seen = note["id"], f":information_source: {note['text']}", self._noticed.get(note["id"])
            if seen is None and note.get("gone"):
                self._noticed[nid] = ["", text]  # resolved before it was ever posted: nothing to show or delete
            elif seen is None:
                channel = await self._project_channel(note["channel"]) if note.get("channel") else await self._channel()
                # a message attachment makes Mattermost skip the OpenGraph link-preview card (ta-chat-adapter 12.4 spike)
                post = await self._mm("POST", "/posts", json={"channel_id": channel, "message": text, "props": {"attachments": [{"fallback": note["text"]}]}})
                self._noticed[nid] = [post["id"], text]  # after the post, so a failed one is retried
            elif seen[0] and note.get("gone"):
                await self._mm("DELETE", f"/posts/{seen[0]}")
                seen[0] = ""
            elif seen[0] and seen[1] != text:
                await self._mm("PUT", f"/posts/{seen[0]}/patch", json={"message": text})
                seen[1] = text
            else:
                continue
            if self.cfg.state_path:
                pathlib.Path(self.cfg.state_path).write_text(json.dumps(self._noticed))
        for item in feed["resolved"]:
            rid = item["request"]
            if rid in self._posts and self._posts[rid][0]:
                pid, text, code = self._posts[rid]
                await self._mm("PUT", f"/posts/{pid}/patch", json={"message": render_done(text, item["outcome"])})
                self._posts[rid][0] = ""  # edited; keep the entry so it is not posted again
                if code:
                    await self._mm("DELETE", f"/posts/{code}")  # a used code must not stay copyable
                    self._posts[rid][2] = "gone"

    async def run(self) -> None:
        while True:
            try:
                await self.once()
            except (httpx.HTTPError, OSError, KeyError, ValueError) as e:
                print(f"controller: {e}" if isinstance(e, ValueError) and "channel" in str(e)
                      else f"controller: {e.__class__.__name__}", file=sys.stderr)  # no URLs or tokens in logs
            await self._sleep(POLL)


def main() -> None:
    cfg = Config.from_env(os.environ)
    asyncio.run(Outbox(cfg, httpx.AsyncClient(timeout=10.0)).run())
