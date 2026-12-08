"""Stand-in for api.github.com, github.com (git over TLS) and Kubernetes TokenReview.

GitHub App behavior is tests/fake_github.py served over HTTP on :8000. Git smart-HTTP for three
bare repos is served over TLS on :443 (the container is aliased as github.com) and accepts only
a live token that covers the repo, like GitHub. `/_state` exposes what the broker did.
"""

import asyncio
import base64
import os
import pathlib
import re
import subprocess
import tempfile

import httpx
import uvicorn
from fake_github import FakeGitHub
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

fake = FakeGitHub(pathlib.Path(os.environ["PUBKEY"]).read_text(),
                  {1: ("octo", ["mine", "other", "secret", "specs", "ta-policy", "work"]),
                   2: ("gate", ["spec", "pub"])})  # the git gate's repos (a separate owner, so the push-tier scenarios are unchanged)
fake.private_repos = {"gate/spec"}
fake.client_id = os.environ["CLIENT_ID"]
fake.writer_secret = os.environ["WRITER_SECRET"]
BROKER_TOKEN = "broker-token"
IDENTITIES = {"sandbox-token": "system:serviceaccount:ws:sandbox",
              "intruder-token": "system:serviceaccount:ws:intruder",
              "controller-token": "system:serviceaccount:tg:controller"}
MM_TOKEN = "mm-bot-token"
posts: dict[str, dict] = {}  # Mattermost stand-in: post id -> {channel, message, edits}


async def tokenreview(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {BROKER_TOKEN}":
        return Response(status_code=401)
    spec = (await request.json())["spec"]
    who = IDENTITIES.get(spec["token"])
    status = {"authenticated": who is not None}
    if who:
        status |= {"user": {"username": who}, "audiences": spec["audiences"]}
    return JSONResponse({"status": status}, status_code=201)


async def set_ci(request: Request) -> Response:
    """Seed what CI says for a repo: {repo, check_runs, statuses, logs}."""
    d = await request.json()
    fake.check_runs[d["repo"]], fake.commit_statuses[d["repo"]] = d.get("check_runs", []), d.get("statuses", [])
    fake.logs.update(d.get("logs", {}))
    return JSONResponse({"ok": True})


async def set_pr(request: Request) -> Response:
    """Stands in for the spec-merge workflow and GitHub: {repo, number, comments?, labels?, merged?, state?}."""
    d = await request.json()
    p = fake.pulls[d["number"] - 1]
    assert p["repo"] == d["repo"]
    p.update({k: d[k] for k in ("comments", "labels", "merged", "state") if k in d})
    return JSONResponse({"ok": True})


async def state(_: Request) -> Response:
    return JSONResponse({
        "suspended": sorted(fake.suspended),
        "tokens": [{"repos": t["repos"], "perms": t["perms"], "revoked": t["revoked"]}
                   for t in fake.tokens.values()],
        "live": sum(1 for t in fake.tokens.values() if not t["revoked"]),
        "pulls": fake.pulls,
        "users_live": sum(1 for t in fake.users.values() if not t["revoked"]),
        "rulesets": {r: [x["name"] for x in v] for r, v in fake.rulesets.items() if v},
    })


async def onboard(request: Request) -> Response:
    """Stands in for the operator running ta-policy/tools/repo_onboard.py (A14): the broker has no writer."""
    from terracotta_general import ruleset
    from terracotta_general.policy import Policy
    repo = (await request.json())["repo"]
    fake.rulesets[repo] = [{**b, "id": i + 1} for i, b in enumerate(ruleset.build(Policy.load("{}").write.push.profile))]
    return JSONResponse({"ok": True})


async def mm_post(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {MM_TOKEN}":
        return Response(status_code=401)
    body = await request.json()
    pid = f"post{len(posts) + 1}"
    posts[pid] = {"channel": body["channel_id"], "message": body["message"], "edits": 0, "deleted": False}
    return JSONResponse({"id": pid}, status_code=201)


async def mm_patch(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {MM_TOKEN}":
        return Response(status_code=401)
    p = posts[request.path_params["pid"]]
    p["message"], p["edits"] = (await request.json())["message"], p["edits"] + 1
    return JSONResponse({})


async def mm_delete(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {MM_TOKEN}":
        return Response(status_code=401)
    posts[request.path_params["pid"]]["deleted"] = True
    return JSONResponse({})


async def mm_teams(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {MM_TOKEN}":
        return Response(status_code=401)
    return JSONResponse([{"id": "team1", "name": "ops"}])


async def mm_channel(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {MM_TOKEN}":
        return Response(status_code=401)
    ids = {"approvals": "chan1", "work": "chan2"}  # `work` is a project channel the broker's policy routes PR links to
    if request.path_params["name"] not in ids:
        return Response(status_code=404)
    return JSONResponse({"id": ids[request.path_params["name"]]})


async def mm_state(_: Request) -> Response:
    return JSONResponse(posts)


async def set_keys(request: Request) -> Response:
    """What a GitHub account's SSH keys page serves: {"login": ["ssh-ed25519 ...", ...]}."""
    fake.ssh_keys = await request.json()
    return Response(status_code=204)


async def approve(request: Request) -> Response:
    """The operator's phone: approve (or deny) the newest device code."""
    fake.approve(request.query_params.get("how", "approved"))
    return Response(status_code=204)


async def protect(request: Request) -> Response:
    fake.protected = set(await request.json())
    return Response(status_code=204)


GIT_ROOT = pathlib.Path("/srv/git")
GIT_URL = re.compile(r"^/([^/]+)/([^/]+)\.git/.*")


EXTRA_FILES = {  # beyond README.md: a project that names its spec store, and the central store repo
    "mine": {"openspec/config.yaml": "store: terracotta-army\n"},
    "specs": {"terracotta-army/openspec/config.yaml": "schema: spec-driven\n",
              "terracotta-army/openspec/specs/.gitkeep": "", "terracotta-army/openspec/changes/.gitkeep": ""},
}


def seed_tree(name: str) -> dict[str, str]:
    """ta-policy starts as the policy-seed template (the broker policy file and its tools)."""
    if name != "ta-policy":
        return {}
    root = pathlib.Path("/seed")
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts}


def seed_repos() -> None:
    for name in ("mine", "other", "secret", "specs", "ta-policy", "work"):
        bare = GIT_ROOT / "octo" / f"{name}.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
        with tempfile.TemporaryDirectory() as w:
            def g(*a):
                subprocess.run(["git", "-C", w, "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True)
            g("init", "-q", "-b", "main")
            files = {"README.md": f"octo/{name}\n", **EXTRA_FILES.get(name, {}), **seed_tree(name)}
            for rel, text in files.items():
                f = pathlib.Path(w, rel)
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
            g("add", ".")
            g("commit", "-q", "-m", "seed")
            g("push", "-q", str(bare), "main")


def git_allowed(request: Request, owner: str, repo: str, write: bool) -> int:
    """Like GitHub: 401 for missing, empty, unknown or revoked credentials; 403 for a live token
    that does not cover this repo or permission; 200 otherwise."""
    h = request.headers.get("authorization", "")
    if not h.startswith("Basic "):
        return 401
    pw = base64.b64decode(h[6:]).decode().partition(":")[2]
    t = fake.tokens.get(pw)
    if not t or t["revoked"] or t["inst"] in fake.suspended:
        return 401
    if repo not in t["repos"] or fake.inst[t["inst"]][0] != owner:
        return 403
    have = t["perms"].get("contents")
    return 200 if have == "write" or (have == "read" and not write) else 403


def pushed_refs(body: bytes) -> list[str]:
    """The ref names a receive-pack request updates (its leading pkt-lines)."""
    refs, i = [], 0
    while i + 4 <= len(body) and (n := int(body[i:i + 4], 16)):
        parts = body[i + 4:i + n].split(b"\0")[0].split(b" ", 2)
        refs += [parts[2].decode().strip()] if len(parts) == 3 else []
        i += n
    return refs


async def git_http(request: Request) -> Response:
    owner, repo = GIT_URL.match(request.url.path).groups()[:2]
    write = "git-receive-pack" in request.url.path or "git-receive-pack" in request.url.query
    code = git_allowed(request, owner, repo, write)
    if code != 200:
        return Response(status_code=code, headers={"WWW-Authenticate": 'Basic realm="github"'} if code == 401 else {})
    pw = base64.b64decode(request.headers["authorization"][6:]).decode().partition(":")[2]
    if (write and request.method == "POST" and pw.startswith("ghs_") and fake.rulesets.get(f"{owner}/{repo}")
            and any(not r.startswith("refs/heads/ta/") for r in pushed_refs(await request.body()))):
        return Response(status_code=403)  # the ruleset: an installation token (the bot) is not on its bypass list
    env = {"GIT_PROJECT_ROOT": str(GIT_ROOT), "GIT_HTTP_EXPORT_ALL": "1", "REMOTE_USER": "x",
           "REQUEST_METHOD": request.method, "PATH_INFO": request.url.path,
           "QUERY_STRING": request.url.query, "CONTENT_TYPE": request.headers.get("content-type", ""),
           "PATH": os.environ["PATH"]}
    if "content-encoding" in request.headers:
        env["HTTP_CONTENT_ENCODING"] = request.headers["content-encoding"]
    body = await request.body()
    env["CONTENT_LENGTH"] = str(len(body))
    out = await asyncio.to_thread(
        lambda: subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True, check=False).stdout)
    head, _, payload = out.partition(b"\r\n\r\n")
    headers, status = {}, 200
    for line in head.decode().split("\r\n"):
        k, _, v = line.partition(": ")
        if k.lower() == "status":
            status = int(v.split()[0])
        elif k:
            headers[k] = v
    return Response(payload, status, headers=headers)


async def github(request: Request) -> Response:
    if GIT_URL.match(request.url.path):
        return await git_http(request)
    r = fake.handle(httpx.Request(request.method, str(request.url), headers=dict(request.headers),
                                  content=await request.body()))
    return Response(r.content, r.status_code, media_type="application/json",
                    headers={k: v for k, v in r.headers.items() if k.lower() == "location"})


app = Starlette(routes=[
    Route("/apis/authentication.k8s.io/v1/tokenreviews", tokenreview, methods=["POST"]),
    Route("/_state", state),
    Route("/_protect", protect, methods=["POST"]),
    Route("/_onboard", onboard, methods=["POST"]),
    Route("/_approve", approve, methods=["POST"]),
    Route("/_keys", set_keys, methods=["POST"]),
    Route("/_ci", set_ci, methods=["POST"]),
    Route("/_pr", set_pr, methods=["POST"]),
    Route("/_mm", mm_state),
    Route("/api/v4/users/me/teams", mm_teams),
    Route("/api/v4/teams/team1/channels/name/{name}", mm_channel),
    Route("/api/v4/posts", mm_post, methods=["POST"]),
    Route("/api/v4/posts/{pid}/patch", mm_patch, methods=["PUT"]),
    Route("/api/v4/posts/{pid}", mm_delete, methods=["DELETE"]),
    Route("/{path:path}", github, methods=["GET", "POST", "PUT", "DELETE"]),
])

async def serve() -> None:
    seed_repos()
    plain = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8000, log_level="warning"))
    tls = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=443, log_level="warning",
                                        ssl_certfile="/keys/tls.crt", ssl_keyfile="/keys/tls.key"))
    await asyncio.gather(plain.serve(), tls.serve())


if __name__ == "__main__":
    asyncio.run(serve())
