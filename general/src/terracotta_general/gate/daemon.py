"""`terracotta-general gate`: the git gate service (ta-git-gate G6).

A second entrypoint of the broker image with its own Deployment: it mounts only the Pusher key and the policy
tree. No Reader key, no admin socket, no approval state.
"""

from __future__ import annotations

import asyncio
import os
import pathlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, TextIO

import httpx
import uvicorn

from terracotta_general.auth import Authenticator, TokenReview
from terracotta_general.daemon import open_audit
from terracotta_general.gate.app import make_app
from terracotta_general.gate.cache import GB, Cache
from terracotta_general.gate.control import serve
from terracotta_general.gate.receive import MAX_PUSH, Receive, install_hooks
from terracotta_general.gate.upstream import Upstream
from terracotta_general.github import App, check_key, normalize_pem
from terracotta_general.policy_tree.fetch import release_getter
from terracotta_general.policy_tree.policyset import PolicySet
from terracotta_general.policy_tree.source import GitHubReleaseApi, PolicySource


@dataclass(frozen=True)
class GateSettings:
    policy_path: str
    sandbox_identity: str
    pusher_key_path: str
    policy_source: bool = False  # TG_POLICY_SOURCE=release: follow ta-policy's releases (TG_POLICY_REPO), TG_POLICY_PATH unused
    policy_repo: str | None = None
    policy_pin: str | None = None
    policy_state: str = "/var/lib/terracotta-gate/policy"  # the last good release; on a volume that outlives the pod
    pusher_client_id: str | None = None  # required: GitHub Apps are not policy
    audience: str = "terracotta-general"
    listen_host: str = "0.0.0.0"
    listen_port: int = 8081
    audit_file: str | None = None
    cache_dir: str = "/var/lib/terracotta-gate"
    cache_max: int = 20 * GB
    repo_max: int = 5 * GB
    max_push: int = MAX_PUSH
    control_socket: str = ""  # default: control.sock in cache_dir, the one place the gate can always write
    github_api: str = "https://api.github.com"
    remote_base: str = "https://github.com"
    kube_api: str = "https://kubernetes.default.svc"
    kube_token_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    kube_ca_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> GateSettings:
        source = env.get("TG_POLICY_SOURCE", "") == "release"
        need = ("TG_SANDBOX_IDENTITY", "TG_GITHUB_APP_PUSHER_KEY_PATH", *(("TG_POLICY_REPO",) if source else ("TG_POLICY_PATH",)))
        missing = [k for k in need if not env.get(k)]
        if missing:
            raise SystemExit(f"missing required environment: {', '.join(missing)}")
        return cls(
            policy_path=env.get("TG_POLICY_PATH", ""), policy_source=source, policy_repo=env.get("TG_POLICY_REPO") or None,
            policy_pin=env.get("TG_POLICY_PIN") or None,
            policy_state=env.get("TG_GATE_POLICY_STATE", cls.policy_state), sandbox_identity=env["TG_SANDBOX_IDENTITY"],
            pusher_key_path=env["TG_GITHUB_APP_PUSHER_KEY_PATH"],
            pusher_client_id=env.get("TG_GITHUB_APP_PUSHER_CLIENT_ID") or None,
            audience=env.get("TG_AUDIENCE", cls.audience), listen_host=env.get("TG_LISTEN_HOST", cls.listen_host),
            listen_port=int(env.get("TG_GIT_GATE_PORT", cls.listen_port)), audit_file=env.get("TG_AUDIT_FILE") or None,
            cache_dir=env.get("TG_GATE_CACHE_DIR", cls.cache_dir),
            cache_max=int(env.get("TG_GATE_CACHE_MAX", cls.cache_max)), repo_max=int(env.get("TG_GATE_REPO_MAX", cls.repo_max)),
            max_push=int(env.get("TG_GATE_MAX_PUSH", cls.max_push)), control_socket=env.get("TG_GATE_CONTROL_SOCKET", cls.control_socket),
            github_api=env.get("TG_GITHUB_API", cls.github_api), remote_base=env.get("TG_GATE_REMOTE_BASE", cls.remote_base),
            kube_api=env.get("TG_KUBE_API", cls.kube_api), kube_token_path=env.get("TG_KUBE_TOKEN_PATH", cls.kube_token_path),
            kube_ca_path=env.get("TG_KUBE_CA_PATH", cls.kube_ca_path),
        )


class SourcePolicy:
    """The policy from ta-policy's releases. No release yet (or none ever good): an empty policy, which has no members and so refuses every repo."""

    def __init__(self, source: PolicySource):
        self.source = source
        source.start()

    def __call__(self) -> PolicySet:
        cur = self.source.current
        if cur is None:
            return PolicySet.deny_all()
        cur.release = self.source.applied.version if self.source.applied else None
        return cur


class DirPolicy:
    """A mounted policy tree (a directory), re-read when anything in it changes. A tree that no longer loads keeps the last good policy."""

    def __init__(self, path: str, on_error: Callable[[str], Any] = lambda msg: None):
        self._path, self._on_error = pathlib.Path(path), on_error
        self._stamp = self._look()
        self._policy = PolicySet.load(self._path)  # the first load must succeed

    def _look(self) -> tuple[tuple[str, float], ...]:
        return tuple((str(p), p.stat().st_mtime) for p in sorted(self._path.rglob("*")) if p.is_file())

    def __call__(self) -> PolicySet:
        try:
            if (stamp := self._look()) != self._stamp:
                self._policy, self._stamp = PolicySet.load(self._path), stamp
        except (OSError, ValueError) as e:
            self._on_error(str(e)[:200])
        return self._policy


def build(settings: GateSettings, auth: Authenticator | None = None, http: httpx.AsyncClient | None = None, sinks: list[TextIO] | None = None) -> Any:
    audit = open_audit(settings.audit_file, sinks)
    policy: Callable[[], PolicySet]
    source: PolicySource | None = None
    if settings.policy_source:
        source = PolicySource(None, settings.policy_state, pin=settings.policy_pin, audit=audit.write,
                              nag=lambda tag, why: audit.write("refused", level="policy", reason=f"release {tag}: {why}"[:200]))
        policy = SourcePolicy(source)
    else:
        policy = DirPolicy(settings.policy_path, lambda msg: audit.write("refused", level="policy", reason=msg))
    audit.version = lambda: policy().version()
    cid = settings.pusher_client_id
    if not cid:
        raise SystemExit("the Pusher App's client id is not set: set TG_GITHUB_APP_PUSHER_CLIENT_ID (GitHub Apps are not policy)")
    key = normalize_pem(pathlib.Path(settings.pusher_key_path).read_text())
    try:
        check_key(key)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    client = http or httpx.AsyncClient(timeout=10.0)
    app = App(cid, key, client, base=settings.github_api, audit=audit)
    if source:
        assert settings.policy_repo  # from_env requires it with TG_POLICY_SOURCE
        source.bind_api(GitHubReleaseApi(settings.policy_repo, release_getter(app, settings.policy_repo, client, settings.github_api)))
    root = pathlib.Path(settings.cache_dir)

    def evicted(repo: str, why: str) -> None:
        audit.write("gate-evict", repo=repo, reason=why)

    cache = Cache(root, settings.cache_max, settings.repo_max, on_evict=evicted)
    base = settings.remote_base.rstrip("/")
    up = Upstream(app, remote=lambda repo: f"{base}/{repo}.git")
    rx = Receive(up, audit, install_hooks(root), gate_for=lambda repo: policy().gate(repo), max_push=settings.max_push)
    identity = auth or TokenReview(settings.audience, settings.kube_api, None,
                                   pathlib.Path(settings.kube_token_path), pathlib.Path(settings.kube_ca_path))
    asgi = make_app(policy, identity, settings.sandbox_identity, cache, up, rx, audit, settings.max_push)
    return asgi, audit, cache, source


async def run(settings: GateSettings) -> None:
    asgi, audit, cache, source = build(settings)
    audit.write("start", reason="gate")
    if source:
        asyncio.get_running_loop().create_task(source.run())
    cache.evict()  # a volume that outgrew a lowered cap is trimmed before serving
    try:  # the control socket is an operator convenience: the gate serves pushes without it
        await serve(settings.control_socket or os.path.join(settings.cache_dir, "control.sock"), asgi.state.budget, audit)
    except OSError as e:
        audit.write("refused", level="push", reason=f"control socket not started: {e.__class__.__name__}")
    await uvicorn.Server(uvicorn.Config(asgi, host=settings.listen_host, port=settings.listen_port,
                                        log_level="warning")).serve()


def main() -> None:
    asyncio.run(run(GateSettings.from_env(os.environ)))


