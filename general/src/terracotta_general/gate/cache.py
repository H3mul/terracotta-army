"""G5: the gate's ephemeral repo cache. Bare repos under `<root>/repos/`, last use = directory mtime.

Nothing here is authoritative: a repo is created on first use, refreshed by the caller, and evicted
least-recently-used (never one in use) once the cache passes its cap. Losing the volume costs a re-fetch.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from terracotta_general.repo import parse_repo

GB = 1024 ** 3


class CacheError(Exception):
    def __init__(self, rule: str, msg: str):
        super().__init__(msg)
        self.rule = rule


def dir_size(p: Path) -> int:
    """Disk use in bytes (allocated blocks, so sparse or tiny-file repos are not under-counted)."""
    total = 0
    for dp, _, files in os.walk(p):
        total += os.lstat(dp).st_blocks * 512
        for f in files:
            total += os.lstat(os.path.join(dp, f)).st_blocks * 512
    return total


class Cache:
    def __init__(self, root: Path, cap: int = 20 * GB, ceiling: int = 5 * GB, target: float = 0.9,
                 on_evict: Callable[[str, str], None] = lambda repo, why: None,
                 clock: Callable[[], float] = time.time):
        self.root, self.cap, self.ceiling, self.target = root / "repos", cap, ceiling, target
        self._on_evict, self._clock = on_evict, clock
        self._locks: dict[str, asyncio.Lock] = {}
        self._users: dict[str, int] = {}
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, repo: str) -> Path:
        return self.root / (parse_repo(repo).lower().replace("/", "__", 1) + ".git")

    def _name(self, d: Path) -> str:
        return d.name[:-4].replace("__", "/", 1)

    @asynccontextmanager
    async def use(self, repo: str) -> AsyncIterator[Path]:
        """Exclusive use of one repo: created if missing, marked used, not evictable while held."""
        key = repo.lower()
        d = self.path(repo)
        self._users[key] = self._users.get(key, 0) + 1
        try:
            async with self._locks.setdefault(key, asyncio.Lock()):
                if not d.exists():
                    await asyncio.to_thread(subprocess.run, ["git", "init", "-q", "--bare", str(d)], check=True)
                self.touch(d)
                yield d
                self.touch(d)
        finally:
            self._users[key] -= 1
            if not self._users[key]:
                del self._users[key]
                self._locks.pop(key, None)

    def touch(self, d: Path) -> None:
        now = self._clock()
        os.utime(d, (now, now))

    def check_ceiling(self, repo: str) -> None:
        """Refuse (and drop) a repo that grew past the per-repo ceiling; call with the repo held."""
        d = self.path(repo)
        if d.exists() and dir_size(d) > self.ceiling:
            shutil.rmtree(d)
            raise CacheError("repo-too-large", f"{repo} exceeds the per-repo cache ceiling of {self.ceiling} bytes")

    def evict(self) -> list[str]:
        """Over the cap: remove least-recently-used repos not in use until under `target` of it."""
        repos = sorted((d for d in self.root.glob("*.git") if d.is_dir()), key=lambda d: d.stat().st_mtime)
        sizes = {d: dir_size(d) for d in repos}
        total, gone = sum(sizes.values()), list[str]()
        if total <= self.cap:
            return gone
        for d in repos:
            if total <= self.cap * self.target:
                break
            name = self._name(d)
            if name in self._users:
                continue
            shutil.rmtree(d)
            total -= sizes[d]
            gone.append(name)
            self._on_evict(name, f"cache over cap ({self.cap} bytes)")
        return gone
