"""Real-git harness for the gate (G14): real bare repos, real `receive-pack` and hook, real HTTP handler on a local
port. Only GitHub's API is a stub (token mint/revoke and repo visibility)."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest
import uvicorn
from factory import policy_set

from terracotta_general.audit import AuditLog
from terracotta_general.gate.app import make_app
from terracotta_general.gate.cache import Cache
from terracotta_general.gate.receive import Receive, install_hooks
from terracotta_general.gate.upstream import Upstream
from terracotta_general.gate.validator import Gate as GateRules
from terracotta_general.github import Token

REPO = "octo/spec"
TOKEN = "ws-token"
ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t", "GIT_TERMINAL_PROMPT": "0"}


def git(*args: str, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", *args], cwd=cwd, env={**os.environ, **ENV}, capture_output=True, text=True, check=False)
    if check and r.returncode:
        raise AssertionError(f"git {' '.join(args)}: {r.stderr}")
    return r


class StubApp:
    """Just enough of the Pusher App: mint, revoke, and a repo lookup that says whether the repo is private."""

    def __init__(self):
        self.private = True
        self.minted: list[dict] = []
        self.revoked = 0
        self.installed = True
        self.pulls: list[dict] = []

    async def installation_for_repo(self, repo: str) -> int:
        from terracotta_general.github import GitHubError
        if not self.installed:
            raise GitHubError("github-not-installed")
        return 1

    async def installation_token(self, inst: int, repos: list[str] | None, perms: dict[str, str]) -> Token:
        self.minted.append({"repos": repos, "perms": perms})
        return Token("ghs_" + "x" * 36, time.time() + 3600, frozenset(repos or []))

    async def revoke(self, token: Token) -> None:
        self.revoked += 1

    def requester(self, token: Token):
        async def request(method: str, path: str, **kw) -> httpx.Response:
            if method == "POST" and path.endswith("/pulls"):
                if any(p["head"] == kw["json"]["head"] for p in self.pulls):
                    return httpx.Response(422, json={})
                self.pulls.append({**kw["json"], "number": 40 + len(self.pulls)})
                return httpx.Response(201, json=self.pulls[-1])
            if method == "GET" and path.endswith("/pulls"):
                return httpx.Response(200, json=[p for p in self.pulls if p["head"] == kw["params"]["head"].split(":")[1]])
            return httpx.Response(200, json={"private": self.private, "default_branch": "main"})
        return request


class StubAuth:
    async def identify(self, token: str) -> str | None:
        return "system:serviceaccount:ws:agent" if token == TOKEN else None


@dataclass
class Gate:
    root: Path
    upstream: Path          # the bare repo standing in for GitHub
    seed: Path              # a human's clone of it
    ws: Path                # the workspace clone, pushing through the gate
    url: str
    app: StubApp
    audit_buf: io.StringIO
    cache: Cache
    up: Upstream | None = None
    gone: list[str] = field(default_factory=list)

    def records(self) -> list[dict]:
        return [json.loads(x) for x in self.audit_buf.getvalue().splitlines()]

    def events(self, name: str | None = None) -> list[dict]:
        return [r for r in self.records() if name is None or r["event"] == name]

    def commit(self, cwd: Path, name: str = "f", text: str | None = None, msg: str = "c") -> str:
        (cwd / name).write_text(text if text is not None else os.urandom(8).hex())
        git("add", "-A", cwd=cwd)
        git("commit", "-q", "-m", msg, cwd=cwd)
        return git("rev-parse", "HEAD", cwd=cwd).stdout.strip()

    def push(self, refspec: str, *flags: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return git("push", *flags, self.url, refspec, cwd=cwd or self.ws, check=False)

    def raw(self, cmds: list[tuple[str, str, str]], pack: bool = True) -> str:
        """Send hand-built ref commands (what a hostile client could send that `git push` never would)."""
        import hashlib
        h = {"Authorization": f"Bearer {TOKEN}"}
        assert httpx.get(self.url + "/info/refs?service=git-receive-pack", headers=h).status_code == 200
        body = b""
        for i, (o, n, r) in enumerate(cmds):
            line = f"{o} {n} {r}" + ("\0 report-status agent=raw" if i == 0 else "")
            body += f"{len(line) + 5:04x}".encode() + line.encode() + b"\n"
        body += b"0000"
        if pack:
            p = b"PACK\0\0\0\2\0\0\0\0"
            body += p + hashlib.sha1(p).digest()
        r = httpx.post(self.url + "/git-receive-pack", content=body, headers=h)
        return r.content.decode(errors="replace")

    def pr(self, **body) -> httpx.Response:
        return httpx.post(self.url.rsplit("/git/", 1)[0] + "/v1/pr", json={"repo": REPO, **body},
                          headers={"Authorization": f"Bearer {TOKEN}"})

    def up_ref(self, ref: str) -> str | None:
        r = git("rev-parse", "-q", "--verify", ref, cwd=self.upstream, check=False)
        return r.stdout.strip() or None

    def human_push(self, refspec: str) -> None:
        git("push", "-q", "--force", str(self.upstream), refspec, cwd=self.seed)


@pytest.fixture
def gate(tmp_path, request):
    m = request.node.get_closest_marker("cache_cap")
    mp = request.node.get_closest_marker("max_push")
    up = tmp_path / "gh" / "octo" / "spec.git"
    git("init", "-q", "--bare", "-b", "main", str(up))
    seed = tmp_path / "seed"
    git("init", "-q", "-b", "main", str(seed))
    (seed / "README").write_text("hi\n")
    git("add", "-A", cwd=seed)
    git("commit", "-q", "-m", "init", cwd=seed)
    git("push", "-q", str(up), "main", cwd=seed)

    buf = io.StringIO()
    audit = AuditLog(buf)
    app = StubApp()
    gone: list[str] = []
    cache = Cache(tmp_path / "cache", **({"cap": m.args[0]} if m else {}), on_evict=lambda r, why: (gone.append(r), audit.write("gate-evict", repo=r, reason=why)))
    upstream = Upstream(app, remote=lambda repo: str(tmp_path / "gh" / (repo + ".git")))  # type: ignore[arg-type]
    gp = request.node.get_closest_marker("gate_policy")  # a resolved gate policy (G16); default: the `ta/**` profile
    rx = Receive(upstream, audit, install_hooks(tmp_path / "cache"), gate_for=(lambda _repo: gp.args[0]) if gp else lambda _repo: GateRules())
    pol = policy_set(**{REPO: {}})
    asgi = make_app(lambda: pol, StubAuth(), "system:serviceaccount:ws:agent", cache, upstream, rx, audit,  # type: ignore[arg-type]
                    max_push=mp.args[0] if mp else 50 * 1024 * 1024)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(asgi, log_level="warning"))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.01)
    port = sock.getsockname()[1]

    ws = tmp_path / "ws"
    git("clone", "-q", str(up), str(ws))
    url = f"http://127.0.0.1:{port}/git/{REPO}"
    git("config", "http.extraheader", f"Authorization: Bearer {TOKEN}", cwd=ws)
    git("config", "http.postBuffer", "1048576", cwd=ws)
    g = Gate(tmp_path, up, seed, ws, url, app, buf, cache, up=upstream, gone=gone)
    g.budget = asgi.state.budget  # type: ignore[attr-defined]
    yield g
    server.should_exit = True
    t.join(5)
