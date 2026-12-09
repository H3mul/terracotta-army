"""`terracotta-general gate`: the git gate service (ta-git-gate G6).

A second entrypoint of the broker image with its own Deployment: it mounts only the Pusher key and the policy
file. No Reader key, no admin socket, no approval state.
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
from terracotta_general.gate.receive import MAX_PUSH, Receive, install_hooks
from terracotta_general.gate.upstream import Upstream
from terracotta_general.github import App, check_key, normalize_pem
from terracotta_general.policy import Policy
from terracotta_general.policy_tree.models import path


@dataclass(frozen=True)
class GateSettings:
    policy_path: str
    sandbox_identity: str
    pusher_key_path: str
    pusher_client_id: str | None = None  # the policy's `github_apps.pusher.client_id` wins
    audience: str = "terracotta-general"
    listen_host: str = "0.0.0.0"
    listen_port: int = 8081
    audit_file: str | None = None
    cache_dir: str = "/var/lib/terracotta-gate"
    cache_max: int = 20 * GB
    repo_max: int = 5 * GB
    max_push: int = MAX_PUSH
    github_api: str = "https://api.github.com"
    remote_base: str = "https://github.com"
    kube_api: str = "https://kubernetes.default.svc"
    kube_token_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    kube_ca_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> GateSettings:
        missing = [k for k in ("TG_POLICY_PATH", "TG_SANDBOX_IDENTITY", "TG_GITHUB_APP_PUSHER_KEY_PATH") if not env.get(k)]
        if missing:
            raise SystemExit(f"missing required environment: {', '.join(missing)}")
        return cls(
            policy_path=env["TG_POLICY_PATH"], sandbox_identity=env["TG_SANDBOX_IDENTITY"],
            pusher_key_path=env["TG_GITHUB_APP_PUSHER_KEY_PATH"],
            pusher_client_id=env.get("TG_GITHUB_APP_PUSHER_CLIENT_ID") or None,
            audience=env.get("TG_AUDIENCE", cls.audience), listen_host=env.get("TG_LISTEN_HOST", cls.listen_host),
            listen_port=int(env.get("TG_GATE_PORT", cls.listen_port)), audit_file=env.get("TG_AUDIT_FILE") or None,
            cache_dir=env.get("TG_GATE_CACHE_DIR", cls.cache_dir),
            cache_max=int(env.get("TG_GATE_CACHE_MAX", cls.cache_max)), repo_max=int(env.get("TG_GATE_REPO_MAX", cls.repo_max)),
            max_push=int(env.get("TG_GATE_MAX_PUSH", cls.max_push)),
            github_api=env.get("TG_GITHUB_API", cls.github_api), remote_base=env.get("TG_GATE_REMOTE_BASE", cls.remote_base),
            kube_api=env.get("TG_KUBE_API", cls.kube_api), kube_token_path=env.get("TG_KUBE_TOKEN_PATH", cls.kube_token_path),
            kube_ca_path=env.get("TG_KUBE_CA_PATH", cls.kube_ca_path),
        )


class FilePolicy:
    """The mounted policy file, re-read when it changes. A file that no longer loads keeps the last good policy."""

    def __init__(self, path: str, on_error: Callable[[str], Any] = lambda msg: None):
        self._path, self._on_error = pathlib.Path(path), on_error
        self._mtime = -1.0
        self._policy = Policy.load(self._path.read_text())  # the first load must succeed
        self._mtime = self._path.stat().st_mtime

    def __call__(self) -> Policy:
        try:
            m = self._path.stat().st_mtime
            if m != self._mtime:
                self._policy, self._mtime = Policy.load(self._path.read_text()), m
        except (OSError, ValueError) as e:
            self._on_error(str(e)[:200])
        return self._policy


def build(settings: GateSettings, auth: Authenticator | None = None, http: httpx.AsyncClient | None = None, sinks: list[TextIO] | None = None) -> Any:
    audit = open_audit(settings.audit_file, sinks)
    policy = FilePolicy(settings.policy_path, lambda msg: audit.write("refused", level="policy", reason=msg))
    cid = settings.pusher_client_id or policy().github_apps.pusher.client_id
    if not cid:
        raise SystemExit("the Pusher App's client id is not set: put " + path(Policy, "github_apps.pusher.client_id") + " in the policy")
    key = normalize_pem(pathlib.Path(settings.pusher_key_path).read_text())
    try:
        check_key(key)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    app = App(lambda: policy().github_apps.pusher.client_id or cid, key, http or httpx.AsyncClient(timeout=10.0),
              base=settings.github_api, audit=audit)
    root = pathlib.Path(settings.cache_dir)

    def evicted(repo: str, why: str) -> None:
        audit.write("gate-evict", repo=repo, reason=why)

    cache = Cache(root, settings.cache_max, settings.repo_max, on_evict=evicted)
    base = settings.remote_base.rstrip("/")
    up = Upstream(app, remote=lambda repo: f"{base}/{repo}.git")
    rx = Receive(up, audit, install_hooks(root), namespace=lambda: policy().write.push.profile.namespace,
                 max_push=settings.max_push)
    identity = auth or TokenReview(settings.audience, settings.kube_api, None,
                                   pathlib.Path(settings.kube_token_path), pathlib.Path(settings.kube_ca_path))
    asgi = make_app(policy, identity, settings.sandbox_identity, cache, up, rx, audit, settings.max_push)
    return asgi, audit, cache


async def run(settings: GateSettings) -> None:
    asgi, audit, cache = build(settings)
    audit.write("start", reason="gate")
    cache.evict()  # a volume that outgrew a lowered cap is trimmed before serving
    await uvicorn.Server(uvicorn.Config(asgi, host=settings.listen_host, port=settings.listen_port,
                                        log_level="warning")).serve()


def main() -> None:
    asyncio.run(run(GateSettings.from_env(os.environ)))


