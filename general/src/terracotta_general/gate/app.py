"""The gate's HTTP surface: `git-receive-pack` for member repos whose `push` is enabled, nothing else (G2, G8)."""

from __future__ import annotations

import base64
import gzip
import json
import time
import zlib
from collections import deque
from collections.abc import Callable
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from terracotta_general.audit import AuditLog
from terracotta_general.auth import Authenticator
from terracotta_general.gate.cache import Cache, CacheError
from terracotta_general.gate.receive import Receive
from terracotta_general.gate.upstream import Upstream
from terracotta_general.gate.validator import RefUpdate, check
from terracotta_general.github import PUSH_PERMS, GitHubError
from terracotta_general.policy_tree.policyset import PolicySet
from terracotta_general.repo import parse_repo

SERVICE = b"001f# service=git-receive-pack\n0000"


def pkt(text: str) -> bytes:
    b = text.encode()
    return f"{len(b) + 4:04x}".encode() + b


def err(msg: str) -> Response:
    """A refusal git prints as `fatal: remote error: <msg>` (an HTTP error status would hide the reason)."""
    return Response(SERVICE + pkt(f"ERR {msg}\n"), media_type="application/x-git-receive-pack-advertisement")


class TooBig(Exception):
    pass


async def read_body(request: Request, cap: int) -> bytes:
    """The request body, de-chunked by the server and gunzipped here, never past `cap` bytes."""
    gz = request.headers.get("content-encoding", "").lower() in ("gzip", "x-gzip")
    d = zlib.decompressobj(31) if gz else None
    out, n = bytearray(), 0
    async for chunk in request.stream():
        data = d.decompress(chunk, cap - n + 1) if d else chunk
        n += len(data)
        if n > cap or (d and d.unconsumed_tail):
            raise TooBig
        out += data
    return bytes(out)


class Budget:
    """The policy's push limits (G15): pushes per repo and in all per rolling day, and pushes in flight. In memory: a restart resets the count.
    Only a push that was accepted is counted (`done(repo, True)`); a refusal spends nothing. Concurrent admits can overshoot a limit by up to `max_concurrent`."""

    IN_FLIGHT_RETRY = 5  # seconds: a push in flight is over soon, there is no exact time

    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock, self._at, self._active = clock, deque[tuple[float, str]](), 0

    def _expire(self) -> None:
        while self._at and self._at[0][0] <= self._clock() - 86400:
            self._at.popleft()

    def admit(self, repo: str, pol: PolicySet) -> str | None:
        """None if one more push may start (it is now in flight, not yet counted), else the reason."""
        self._expire()
        if self._active >= pol.max_concurrent:
            return "too many pushes in flight"
        if len(self._at) >= pol.per_day:
            return "daily push limit reached"
        if sum(1 for _, r in self._at if r == repo) >= pol.per_repo_per_day(repo):
            return "daily push limit for this repo reached"
        self._active += 1
        return None

    def done(self, repo: str, ok: bool) -> None:
        self._active -= 1
        if ok:
            self._at.append((self._clock(), repo))

    def retry_after(self, repo: str, why: str) -> int:
        """Seconds until the oldest push that counts against the refusal ages out of the day."""
        if why == "too many pushes in flight":
            return self.IN_FLIGHT_RETRY
        oldest = next((t for t, r in self._at if why == "daily push limit reached" or r == repo), self._clock())
        return max(1, int(oldest + 86400 - self._clock()) + 1)

    def show(self) -> dict[str, Any]:
        self._expire()
        repos: dict[str, int] = {}
        oldest: dict[str, float] = {}
        for t, r in self._at:  # oldest first: the first time seen is the oldest
            repos[r] = repos.get(r, 0) + 1
            oldest.setdefault(r, t)
        return {"counted": len(self._at), "in_flight": self._active, "repos": repos, "oldest": oldest, "at": self._clock()}


PR_WINDOW = 86400.0  # a PR may only name a branch the gate pushed in the last day (G7)
TITLE_MAX, BODY_MAX = 200, 8000


def make_app(policy: Callable[[], PolicySet], auth: Authenticator, sandbox_identity: str, cache: Cache, up: Upstream,
             rx: Receive, audit: AuditLog, max_push: int) -> Starlette:

    budget = Budget()

    async def authn(request: Request) -> str | Response:
        h = request.headers.get("authorization", "")
        tok = ""
        if h.lower().startswith("bearer "):
            tok = h[7:].strip()
        elif h.lower().startswith("basic "):
            try:
                tok = base64.b64decode(h[6:]).decode().partition(":")[2]
            except ValueError:
                tok = ""
        who = await auth.identify(tok) if tok else None
        if who != sandbox_identity:
            return Response("authentication required", 401, headers={"WWW-Authenticate": 'Basic realm="terracotta-gate"'})
        return who

    async def gate(request: Request, name: str) -> tuple[str, str] | Response:
        who = await authn(request)
        if isinstance(who, Response):
            return who
        return await eligible(name, who)

    async def eligible(name: str, who: str) -> tuple[str, str] | Response:
        try:
            repo = parse_repo(name.removesuffix(".git"))
        except ValueError:
            return PlainTextResponse("not found", 404)
        if getattr(policy, "unavailable", False):  # followed from the broker and none served yet: say that, not "not a member"
            audit.write("gate-refused", repo=repo.lower(), caller=who, reason="policy-unavailable")
            return err("policy unavailable: the gate has no policy from the broker yet; wait a minute and retry, then tell the user")
        if not policy().gate_eligible(repo).allowed:
            audit.write("gate-refused", repo=repo.lower(), caller=who, reason="not-eligible")
            return err(f"{repo} is not served by the gate (no GitRepo document with push enabled): push it yourself")
        return repo.lower(), who

    def named(request: Request) -> str:
        return str(request.path_params["owner"]) + "/" + str(request.path_params["repo"])

    async def info_refs(request: Request) -> Response:
        if request.query_params.get("service") != "git-receive-pack":
            return PlainTextResponse("not found", 404)  # no upload-pack: reads go to GitHub with the Reader token
        g = await gate(request, named(request))
        if isinstance(g, Response):
            return g
        repo, who = g
        async with cache.use(repo) as d:
            scope = rx.gate(repo)
            try:
                r = await up.refresh(repo, d, shallow=scope.paths is None)
            except GitHubError:
                audit.write("gate-refused", repo=repo, caller=who, reason="unverifiable")
                return err(f"cannot verify {repo} with GitHub (emergency stop, or the Pusher App is suspended or not installed on it)")
            if r.rc != 0:
                return err(f"cannot refresh {repo} from GitHub")
            try:
                cache.check_ceiling(repo)
            except CacheError as e:
                return err(str(e))
            body = SERVICE + await rx.advertise(d)
        return Response(body, media_type="application/x-git-receive-pack-advertisement", headers={"Cache-Control": "no-cache"})

    async def receive(request: Request) -> Response:
        g = await gate(request, named(request))
        if isinstance(g, Response):
            return g
        repo, who = g
        if why := budget.admit(repo, policy()):
            audit.write("gate-refused", repo=repo, caller=who, reason=why)
            return PlainTextResponse(f"push refused: {why}", 429, headers={"Retry-After": str(budget.retry_after(repo, why))})
        ok = False
        try:
            try:
                body = await read_body(request, max_push)
            except (TooBig, zlib.error, gzip.BadGzipFile):
                audit.write("gate-refused", repo=repo, caller=who, reason="body-too-large")
                return PlainTextResponse("push too large", 413)
            async with cache.use(repo) as d:
                r = await rx.receive(repo, d, body, who)
                ok = r.accepted
        finally:
            budget.done(repo, ok)
        cache.evict()
        return Response(r.out, media_type="application/x-git-receive-pack-result", headers={"Cache-Control": "no-cache"})

    async def pr(request: Request) -> Response:
        """G7: open a pull request for a `ta/**` branch the gate pushed. No merge endpoint exists."""
        def bad(why: str) -> Response:
            return PlainTextResponse(why, 400)

        who0 = await authn(request)
        if isinstance(who0, Response):
            return who0
        try:
            d = json.loads(await read_body(request, 64 * 1024))
            repo_in, head, title, text = d["repo"], d["head"], str(d["title"]), str(d.get("body", ""))
            if not all(isinstance(x, str) for x in (repo_in, head)):
                raise ValueError
        except (TooBig, ValueError, KeyError, TypeError):
            return bad("body must be JSON: repo, head, title, optional body")
        g = await eligible(repo_in, who0)
        if isinstance(g, Response):
            return g
        repo, who = g
        if not title.strip() or len(title) > TITLE_MAX or len(text) > BODY_MAX:
            return bad(f"title is required, at most {TITLE_MAX} characters; body at most {BODY_MAX}")
        try:
            default = await up.default_branch(repo)
        except GitHubError:
            default = None
        v = check([RefUpdate("1" * 40, "2" * 40, f"refs/heads/{head}")], rx.gate(repo), default)
        if not v.ok:
            return bad(f"head {head!r} is not a branch the gate serves ({v.rule})")
        if rx.pushed.get((repo, head), 0.0) < time.time() - PR_WINDOW:
            return bad("the gate has not pushed that branch in the last 24 hours: push it first")
        try:
            async with up.token(repo, PUSH_PERMS) as t:
                call = up.api(t)
                info = await call("GET", f"/repos/{repo}")
                base = info.json()["default_branch"]
                if d.get("base") not in (None, base):
                    return bad(f"base must be the default branch ({base})")
                r = await call("POST", f"/repos/{repo}/pulls", json={"title": title, "head": head, "base": base, "body": text})
                if r.status_code == 422:  # one for this branch already exists: return it
                    r = await call("GET", f"/repos/{repo}/pulls", params={"state": "open", "head": f"{repo.split('/')[0]}:{head}"})
                    made = r.json()[0]
                else:
                    made = r.json() if r.status_code == 201 else None
            if made is None:
                return PlainTextResponse("GitHub refused the pull request", 502)
            number = int(made["number"])
        except (GitHubError, KeyError, ValueError, IndexError, TypeError):
            return PlainTextResponse("GitHub refused the pull request", 502)
        audit.write("gate-pr", repo=repo, ref=f"refs/heads/{head}"[:200], caller=who, reason=f"pr {number}")
        return Response(json.dumps({"number": number, "url": f"https://github.com/{repo}/pull/{number}"}), media_type="application/json")

    app = Starlette(routes=[
        Route("/v1/pr", pr, methods=["POST"]),
        Route("/git/{owner}/{repo}/info/refs", info_refs),
        Route("/git/{owner}/{repo}/git-receive-pack", receive, methods=["POST"]),
    ])
    app.state.budget = budget  # tests read it; the broker will ask for it (ta-release-v0-2-6 12.1)
    return app
