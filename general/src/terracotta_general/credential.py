"""What the sandbox's git credential helper is told for one git request."""

from __future__ import annotations

from terracotta_general.broker import Broker
from terracotta_general.github import GitHubError
from terracotta_general.repo import parse_repo
from terracotta_general.requests import TransitionError

CLI = "terracotta-general"


def _split(path: str) -> str:
    p = path.strip("/")
    p = p.removesuffix(".git")
    return parse_repo(p).lower()


RETRY_AFTER = 3  # seconds the helper waits between polls while the human decides


async def _write_pending(b: Broker, repo: str, rid: str, caller: str) -> tuple[int, dict]:
    """No write grant yet: join the open approval, or start one (only when no `request` was named,
    so a finished or refused approval is never silently restarted by the helper's own poll)."""
    d = b.policy().decide(repo, "write")
    if not d.allowed or not b.writes:
        b.audit.write("denied", repo=repo, level="write", caller=caller, reason=d.reason if b.writes else "write tier off")
        return 403, {"hint": f"write refused: ask the operator ({CLI} check {repo})"}
    if rid:
        why = b.writes.outcome(rid)
        if why and why != "approved":
            b.audit.write("denied", repo=repo, level="write", caller=caller, reason=why)
            return 403, {"hint": f"write approval did not complete ({why}); run the push again to ask again"}
    pend = b.writes.waiting(repo)
    if pend is None and not rid:
        try:
            pend, _ = await b.writes.begin(repo, None, caller)
        except (PermissionError, TransitionError, GitHubError) as e:
            b.audit.write("denied", repo=repo, level="write", caller=caller, reason=str(e)[:200])
            return 403, {"hint": f"write approval could not start: {e}"[:200]}
    if pend is None:
        b.audit.write("denied", repo=repo, level="write", caller=caller, reason="no active write grant")
        return 403, {"hint": "the write approval ended; run the push again to ask again"}
    return 202, {"state": "pending", "request": pend.id, "retry_after": RETRY_AFTER}


async def serve_credential(b: Broker, host: str, path: str, username: str, caller: str,
                           rid: str = "") -> tuple[int, dict]:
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
        wt = await b.writes.token_for(repo) if b.writes else None
        if wt is not None:
            b.audit.write("served", repo=repo, level="write", caller=caller)
            return 200, {"username": "x-access-token", "password": wt.value, "expires_at": int(wt.expires_at)}
        return await _write_pending(b, repo, rid, caller)

    token = b.standing.token_for(repo) if b.standing else None
    level = "standing"
    if token is None and b.grants:
        token, level = await b.grants.token_for(repo), "read"
    if token is not None:
        b.audit.write("served", repo=repo, level=level, caller=caller)
        return 200, {"username": "x-access-token", "password": token.value, "expires_at": int(token.expires_at)}

    d = b.policy().decide(repo, "read")
    hint = f"{CLI} grant read {repo}" if d.allowed else f"not readable: ask the operator ({CLI} check {repo})"
    b.audit.write("denied", repo=repo, level="read", caller=caller, reason=d.reason)
    return 403, {"hint": hint}
