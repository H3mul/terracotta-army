"""What the sandbox's git credential helper is told for one git request."""

from __future__ import annotations

from typing import Any

from terracotta_general.broker import Broker
from terracotta_general.policy import Code, Level
from terracotta_general.repo import parse_repo

CLI = "terracotta-general"


def _split(path: str) -> str:
    p = path.strip("/")
    p = p.removesuffix(".git")
    return parse_repo(p).lower()


PUSH_YOURSELF = ("this repo is not repo-onboarded for agent pushes. Do not retry. Stop and tell the user: "
                 "fetch the branch from the workspace and push it from their own machine, or fork the repo, onboard the fork, then ask me to adopt it (ws remote adopt-fork)")


def _write_refused(b: Broker, repo: str, caller: str) -> tuple[int, dict[str, Any]]:
    """No push token (D22): the operator pushes it by hand. A repo that policy forbids says so instead."""
    d = b.policy().push_eligible(repo) if b.pushes is not None else None
    if d is None:
        reason = "push tier off"
    elif d.allowed:
        reason = "not repo-onboarded, not installed or not confined (see `ta repo-onboard check`)"
    else:
        reason = d.reason
    b.audit.write("denied", repo=repo, level="write", caller=caller, reason=reason)
    if d is not None and not d.allowed and d.code not in (Code.NOT_LISTED, Code.CRITICAL_NEEDS_ENTRY):
        return 403, {"hint": f"write refused by policy: ask the operator ({CLI} check {repo})"}
    return 403, {"hint": f"terracotta: {PUSH_YOURSELF}"}


async def serve_credential(b: Broker, host: str, path: str, username: str, caller: str) -> tuple[int, dict[str, Any]]:
    """Returns (http status, json body). Denials carry a `hint` naming the operator command."""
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
        if b.pushes:  # the unattended tier first: only a confined repo that policy admits to it
            pt, _ = await b.pushes.token_for(repo, caller)
            if pt is not None:
                b.audit.write("served", repo=repo, level="push", caller=caller)
                return 200, {"username": "x-access-token", "password": pt.value, "expires_at": int(pt.expires_at)}
        return _write_refused(b, repo, caller)

    token = b.standing.token_for(repo) if b.standing else None
    level = "standing"
    if token is None and b.grants:
        token, level = await b.grants.token_for(repo), "read"
    if token is not None:
        b.audit.write("served", repo=repo, level=level, caller=caller)
        return 200, {"username": "x-access-token", "password": token.value, "expires_at": int(token.expires_at)}

    d = b.policy().decide(repo, Level.READ)
    hint = f"{CLI} grant read {repo}" if d.allowed else f"not readable: ask the operator ({CLI} check {repo})"
    b.audit.write("denied", repo=repo, level="read", caller=caller, reason=d.reason)
    return 403, {"hint": hint}
