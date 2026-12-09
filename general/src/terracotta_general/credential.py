"""What the sandbox's git credential helper is told for one git request: a read token for a member, else nothing."""

from __future__ import annotations

from typing import Any

from terracotta_general.broker import Broker
from terracotta_general.repo import parse_repo

CLI = "terracotta-general"


def _split(path: str) -> str:
    p = path.strip("/")
    p = p.removesuffix(".git")
    return parse_repo(p).lower()


async def serve_credential(b: Broker, host: str, path: str, username: str, caller: str) -> tuple[int, dict[str, Any]]:
    """Returns (http status, json body). Denials carry a `hint`. Writes never come here: they go to the gate, which holds the only write credential."""
    if b.life and b.life.stopped:
        b.audit.write("denied", caller=caller, reason="emergency stop")
        return 503, {"hint": "emergency stop is active; the operator must run `terracotta-general resume`"}
    if host != "github.com":
        return 403, {"hint": f"host {host!r} is not served"}
    try:
        repo = _split(path)
    except ValueError as e:
        return 400, {"error": str(e)}
    if username == "writer":
        b.audit.write("denied", repo=repo, level="write", caller=caller, reason="writes go through the gate")
        return 403, {"hint": "terracotta: there is no write credential here; push through the git gate (ws remote), or stop and tell the user"}
    d = b.policy().decide_read(repo)
    token = await b.reads.token_for(repo) if d.allowed and b.reads else None
    if token is not None:
        b.audit.write("served", repo=repo, level="read", caller=caller)
        return 200, {"username": "x-access-token", "password": token.value, "expires_at": int(token.expires_at)}
    b.audit.write("denied", repo=repo, level="read", caller=caller, reason=d.reason)
    return 403, {"hint": f"not readable: {d.reason} (ask the operator: {CLI} check {repo})"}
