from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    policy_path: str
    sandbox_identity: str
    reader_client_id: str | None  # fallback: the policy's `github_apps.reader.client_id` wins
    reader_key_path: str
    audience: str = "terracotta-general"
    admin_socket: str = "/run/terracotta/admin.sock"
    listen_host: str = "0.0.0.0"
    listen_port: int = 8080
    audit_file: str | None = None
    pusher_client_id: str | None = None  # the Pusher App: the push tier is off unless both are set
    pusher_key_path: str | None = None
    push_tokens_path: str | None = None  # default: next to the state file
    policy_repo: str | None = None  # owner/name of ta-policy: `repo-onboard` opens its policy PR there (off when unset)
    policy_file: str = "deploy/broker.yaml"
    policy_source: bool = False  # TG_POLICY_SOURCE=release: the policy is ta-policy's latest release (needs TG_POLICY_REPO); TG_POLICY_PATH is then unused
    policy_pin: str | None = None  # TG_POLICY_PIN: hold this release tag instead of following `latest`
    controller_identity: str | None = None  # the one ServiceAccount allowed to call /c/v1 (read-only)
    operator_github_users: tuple[str, ...] = ()  # their GitHub keys become operator SSH keys
    operator_keys_path: str = "/var/lib/terracotta-shared/authorized_keys.github"  # shared read-only with sshd
    state_path: str = "/var/lib/terracotta/state.json"
    # Endpoints and paths below default to production; the compose harness points them at a stub.
    github_api: str = "https://api.github.com"
    github_web: str = "https://github.com"  # where operator SSH keys are listed (`keys refresh`)
    kube_api: str = "https://kubernetes.default.svc"
    kube_token_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    kube_ca_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        source = env.get("TG_POLICY_SOURCE", "") == "release"
        missing = [k for k in ("TG_POLICY_PATH", "TG_SANDBOX_IDENTITY", "TG_GITHUB_APP_READER_KEY_PATH", *(("TG_POLICY_REPO",) if source else ())) if not env.get(k) and not (source and k == "TG_POLICY_PATH")]
        if missing:
            raise SystemExit(f"missing required environment: {', '.join(missing)}")
        return cls(
            policy_path=env.get("TG_POLICY_PATH", ""),
            policy_source=source,
            policy_pin=env.get("TG_POLICY_PIN") or None,
            sandbox_identity=env["TG_SANDBOX_IDENTITY"],
            reader_client_id=env.get("TG_GITHUB_APP_READER_CLIENT_ID") or None,
            reader_key_path=env["TG_GITHUB_APP_READER_KEY_PATH"],
            audience=env.get("TG_AUDIENCE", cls.audience),
            admin_socket=env.get("TG_ADMIN_SOCKET", cls.admin_socket),
            listen_host=env.get("TG_LISTEN_HOST", cls.listen_host),
            listen_port=int(env.get("TG_LISTEN_PORT", cls.listen_port)),
            audit_file=env.get("TG_AUDIT_FILE") or None,
            pusher_client_id=env.get("TG_GITHUB_APP_PUSHER_CLIENT_ID") or None,
            pusher_key_path=env.get("TG_GITHUB_APP_PUSHER_KEY_PATH") or None,
            push_tokens_path=env.get("TG_PUSH_TOKENS_PATH") or None,
            policy_repo=env.get("TG_POLICY_REPO") or None,
            policy_file=env.get("TG_POLICY_FILE") or "deploy/broker.yaml",
            controller_identity=env.get("TG_CONTROLLER_IDENTITY") or None,
            operator_github_users=tuple(u for u in env.get("TG_OPERATOR_GITHUB_USERS", "").replace(",", " ").split() if u),
            operator_keys_path=env.get("TG_OPERATOR_KEYS_PATH", cls.operator_keys_path),
            state_path=env.get("TG_STATE_PATH", cls.state_path),
            github_api=env.get("TG_GITHUB_API", cls.github_api),
            github_web=env.get("TG_GITHUB_WEB", cls.github_web),
            kube_api=env.get("TG_KUBE_API", cls.kube_api),
            kube_token_path=env.get("TG_KUBE_TOKEN_PATH", cls.kube_token_path),
            kube_ca_path=env.get("TG_KUBE_CA_PATH", cls.kube_ca_path),
        )
