"""The gate's HTTP surface: `git-receive-pack` for private repos in `write.push.gate`, nothing else (G2, G8)."""

from __future__ import annotations

import gzip
import zlib
from collections.abc import Callable

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from terracotta_general.audit import AuditLog
from terracotta_general.auth import Authenticator
from terracotta_general.gate.cache import Cache, CacheError
from terracotta_general.gate.receive import Receive
from terracotta_general.gate.upstream import Upstream
from terracotta_general.github import GitHubError
from terracotta_general.policy import Policy
from terracotta_general.pushes import CHECK_PERMS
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


def make_app(policy: Callable[[], Policy], auth: Authenticator, sandbox_identity: str, cache: Cache, up: Upstream,
             rx: Receive, audit: AuditLog, max_push: int) -> Starlette:

    async def gate(request: Request) -> tuple[str, str] | Response:
        h = request.headers.get("authorization", "")
        tok = ""
        if h.lower().startswith("bearer "):
            tok = h[7:].strip()
        elif h.lower().startswith("basic "):
            import base64
            try:
                tok = base64.b64decode(h[6:]).decode().partition(":")[2]
            except ValueError:
                tok = ""
        who = await auth.identify(tok) if tok else None
        if who != sandbox_identity:
            return Response("authentication required", 401, headers={"WWW-Authenticate": 'Basic realm="terracotta-gate"'})
        try:
            repo = parse_repo(request.path_params["owner"] + "/" + request.path_params["repo"].removesuffix(".git"))
        except ValueError:
            return PlainTextResponse("not found", 404)
        if not policy().gate_eligible(repo).allowed:
            audit.write("gate-refused", repo=repo.lower(), caller=who, reason="not-eligible")
            return err(f"{repo} is not served by the gate (write.push.gate): push it yourself")
        return repo.lower(), who

    async def private_ok(repo: str) -> bool:
        try:
            async with up.token(repo, CHECK_PERMS) as t:
                return await up.is_private(repo, t)
        except GitHubError:
            return False

    async def info_refs(request: Request) -> Response:
        if request.query_params.get("service") != "git-receive-pack":
            return PlainTextResponse("not found", 404)  # no upload-pack: reads go to GitHub with the Reader token
        g = await gate(request)
        if isinstance(g, Response):
            return g
        repo, who = g
        if not await private_ok(repo):
            audit.write("gate-refused", repo=repo, caller=who, reason="not-private")
            return err(f"{repo} is not a private repository: the gate serves private repos only")
        async with cache.use(repo) as d:
            r = await up.refresh(repo, d)
            if r.rc != 0:
                return err(f"cannot refresh {repo} from GitHub")
            try:
                cache.check_ceiling(repo)
            except CacheError as e:
                return err(str(e))
            body = SERVICE + await rx.advertise(d)
        return Response(body, media_type="application/x-git-receive-pack-advertisement", headers={"Cache-Control": "no-cache"})

    async def receive(request: Request) -> Response:
        g = await gate(request)
        if isinstance(g, Response):
            return g
        repo, who = g
        if not await private_ok(repo):
            audit.write("gate-refused", repo=repo, caller=who, reason="not-private")
            return PlainTextResponse("not a private repository", 403)
        try:
            body = await read_body(request, max_push)
        except (TooBig, zlib.error, gzip.BadGzipFile):
            audit.write("gate-refused", repo=repo, caller=who, reason="body-too-large")
            return PlainTextResponse("push too large", 413)
        async with cache.use(repo) as d:
            r = await rx.receive(repo, d, body, who)
        cache.evict()
        return Response(r.out, media_type="application/x-git-receive-pack-result", headers={"Cache-Control": "no-cache"})

    return Starlette(routes=[
        Route("/git/{owner}/{repo}/info/refs", info_refs),
        Route("/git/{owner}/{repo}/git-receive-pack", receive, methods=["POST"]),
    ])
