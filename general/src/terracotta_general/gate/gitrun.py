"""Running git for the gate: a scrubbed environment, no prompts, no user or system config."""

from __future__ import annotations

import asyncio
import base64
import os
from collections.abc import Mapping
from dataclasses import dataclass

TIMEOUT = 300.0


@dataclass(frozen=True)
class Result:
    rc: int
    out: bytes
    err: str
    accepted: bool = False  # set by Receive.receive: the gate let the push through and GitHub took it


def base_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
    env.update(extra or {})
    return env


def config_env(pairs: list[tuple[str, str]]) -> dict[str, str]:
    """`-c key=value` pairs as GIT_CONFIG_* variables, so a token never appears in an argument list."""
    env = {"GIT_CONFIG_COUNT": str(len(pairs))}
    for i, (k, v) in enumerate(pairs):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    return env


def auth_config(token: str) -> list[tuple[str, str]]:
    cred = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return [("http.extraheader", f"Authorization: Basic {cred}")]


async def git(*args: str, env: Mapping[str, str] | None = None, stdin: bytes | None = None,
              timeout: float = TIMEOUT) -> Result:
    p = await asyncio.create_subprocess_exec(
        "git", *args, env=base_env(env), stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(p.communicate(stdin), timeout)
    except TimeoutError:
        p.kill()
        await p.wait()
        return Result(124, b"", "git timed out")
    return Result(p.returncode or 0, out, err.decode(errors="replace"))
