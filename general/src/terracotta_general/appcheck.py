"""Runtime feedback on GitHub App setup: say what to fix by hand when an App lacks what the broker will ask of it.

The Reader and the Pusher have keys, so the broker can read their own permissions (`GET /app`) and what each
installation has accepted (`GET /app/installations`) and compare them with what it mints. This runs at start,
hourly, and at once (rate limited) after a refused token mint. The Admin has no key: it can only be judged by a
refused token narrowing, which the warning says. Texts are built here from fixed words and validated names; nothing
from GitHub's answers is copied into them. Warnings go to status, the audit log and the operator's chat; the
sandbox never sees them.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Callable

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError

LEVEL = {"read": 1, "write": 2, "admin": 3}
LEVEL_TEXT = {"read": "Read-only", "write": "Read and write", "admin": "Admin"}
LABEL = {"contents": "Contents", "metadata": "Metadata", "pull_requests": "Pull requests", "checks": "Checks",
         "actions": "Actions", "statuses": "Commit statuses", "administration": "Administration",
         "workflows": "Workflows", "secrets": "Secrets"}
NEVER = {"reader": "write", "pusher": "administration workflows secrets"}  # reader: nothing above read
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}")
POKE_EVERY = 60.0  # seconds between checks triggered by refused mints


def _fmt(perms: dict[str, str]) -> str:
    return ", ".join(f"{LABEL[k]} ({LEVEL_TEXT[v]})" for k, v in perms.items())


def _short(missing: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in missing.items() if k in LABEL and v in LEVEL}


class Watch:
    def __init__(self, apps: dict[str, App], expect: Callable[[str], dict[str, str]], audit: AuditLog,
                 clock: Callable[[], float] = time.time, interval: float = 3600.0):
        self._apps, self._expect, self._audit, self._clock, self._interval = apps, expect, audit, clock, interval
        self._warn: dict[str, dict[str, str]] = {}  # app -> warning code -> text
        self._last: dict[str, float] = {}
        self._tasks: set[asyncio.Task] = set()

    # -- what is wrong now

    def lines(self) -> list[str]:
        return [t for w in self._warn.values() for t in w.values()]

    def feed(self) -> list[dict]:
        return [{"id": f"appwarn-{n}-{c}", "text": t[:300]} for n, w in self._warn.items() for c, t in w.items()]

    def _set(self, name: str, new: dict[str, str]) -> None:
        if new != self._warn.get(name, {}):
            self._audit.write("app-warning", level=name, state="set" if new else "cleared", reason=" ".join(sorted(new)) or "ok")
        if new:
            self._warn[name] = new
        else:
            self._warn.pop(name, None)

    # -- triggers

    def poke(self, name: str) -> None:
        """A token mint was refused: look at that App now (at most once a minute)."""
        now = self._clock()
        if name in self._apps and now - self._last.get(name, -1e9) >= POKE_EVERY:
            self._last[name] = now
            with contextlib.suppress(RuntimeError):  # no running loop: a sync caller in a test
                t = asyncio.get_running_loop().create_task(self.check(name))
                self._tasks.add(t)
                t.add_done_callback(self._tasks.discard)

    def admin_result(self, ok: bool) -> None:
        """The Admin has no key to inspect: a refused narrowing is the only sign, a good one clears it."""
        self._set("admin", {} if ok else {"narrow": (
            "Admin App: GitHub refused to narrow a user token. Check it has Administration, Contents and Pull requests "
            "(Read and write), is installed on the repo and on ta-policy, and that the client secret in the broker is current.")})

    async def run(self) -> None:
        while True:
            for name in self._apps:
                with contextlib.suppress(Exception):
                    await self.check(name)
            await asyncio.sleep(self._interval)

    # -- the comparison

    async def check(self, name: str) -> None:
        app, need = self._apps[name], self._expect(name)
        label = name.capitalize()
        try:
            info = await app.describe()
        except GitHubError as e:
            if str(e) == "github-unauthorized":
                self._set(name, {"key": f"{label} App: GitHub rejected its private key or client id. Fix: generate a new key on the "
                                        "App's settings page, seal it for the broker, and check the client id matches that App."})
            return  # unreachable or odd answer: no verdict, keep what we know
        out: dict[str, str] = {}
        slug, owner, kind = str(info.get("slug", "")), str(info.get("owner", "")), str(info.get("owner_type", ""))
        where = ("the App's settings page (GitHub > Settings > Developer settings > GitHub Apps)" if not NAME.fullmatch(slug) else
                 f"https://github.com/organizations/{owner}/settings/apps/{slug}" if kind == "Organization" and NAME.fullmatch(owner)
                 else f"https://github.com/settings/apps/{slug}")
        have = info.get("permissions", {})
        missing = _short({k: v for k, v in need.items() if LEVEL.get(have.get(k, ""), 0) < LEVEL[v]})
        if missing:
            out["app-missing"] = (f"{label} App lacks {_fmt(missing)}. Fix: open {where} > Permissions & events, set them, save; "
                                  "then each installation owner must accept the change.")
        never = NEVER.get(name, "")
        excess = {k: v for k, v in have.items() if k in LABEL and v in LEVEL and (
            (never == "write" and LEVEL[v] > 1) or k in never.split())}
        if excess:
            out["app-excess"] = (f"{label} App holds {_fmt(excess)}, which it must not have. Fix: remove them at {where} "
                                 "> Permissions & events and save.")
        if not missing:  # the App has them: has every installation accepted them?
            try:
                insts = await app.installations()
            except GitHubError:
                insts = []
            for i in insts:
                lack = _short({k: v for k, v in need.items() if LEVEL.get(i.permissions.get(k, ""), 0) < LEVEL[v]})
                if lack and not i.suspended and NAME.fullmatch(i.login):
                    url = (f"https://github.com/organizations/{i.login}/settings/installations/{i.id}" if i.org
                           else f"https://github.com/settings/installations/{i.id}")
                    out[f"inst-{i.login}"] = (f"{label} App on {i.login} has not accepted {_fmt(lack)}. Fix: the owner opens {url} "
                                              "and accepts the new permissions; until then token requests there fail.")
        self._set(name, out)
