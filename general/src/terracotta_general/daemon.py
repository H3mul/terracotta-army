"""`terracotta-general serve`: policy load, audit sinks, and both HTTP servers."""

from __future__ import annotations

import asyncio
import contextlib
import grp
import os
import pathlib
import socket
import sys

import httpx
import uvicorn

from terracotta_general.api import admin_app, apply_policy, sandbox_app
from terracotta_general.appcheck import Watch
from terracotta_general.audit import GENESIS, AuditError, AuditLog, repair_tail, resume_point
from terracotta_general.auth import TokenReview
from terracotta_general.broker import Broker
from terracotta_general.config import Settings
from terracotta_general.github import App, check_key, normalize_pem
from terracotta_general.grants import Grants
from terracotta_general.harden import Hardens
from terracotta_general.keys import KeyRefresher
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.policy import Installed, Policy, PolicyView
from terracotta_general.policy_tree.fetch import release_getter
from terracotta_general.policy_tree.models import path
from terracotta_general.policy_tree.source import GitHubReleaseApi, PolicySource
from terracotta_general.pushes import CI_READ, PUSH_PERMS, PushGrants
from terracotta_general.requests import RequestStore
from terracotta_general.standing import READ_PERMS, StandingRead

POLICY_POLL = 30.0  # seconds between looks at the mounted policy file


def open_audit(audit_file: str | None, sinks=None) -> AuditLog:
    """The hash-chained audit log: stdout and, if set, a file whose previous chain is continued (the gate uses it too)."""
    prev, seq, repaired = GENESIS, 0, False
    if sinks is None:
        sinks = [sys.stdout]
        if audit_file:
            path = pathlib.Path(audit_file)
            try:  # continue the previous run's chain; refuse to start on a broken one
                repaired = path.exists() and repair_tail(path)
                prev, seq = resume_point(path.read_text().splitlines()) if path.exists() else (GENESIS, 0)
            except AuditError as e:
                raise SystemExit(f"audit file {path} fails verification: {e}") from None
            sinks.append(open(path, "a"))  # noqa: SIM115 - lives for the process
    audit = AuditLog(*sinks, prev=prev, seq=seq)
    if repaired:
        audit.write("start", reason="audit file ended in a half-written record; it was cut off")
    return audit


def build(settings: Settings, auth=None, sinks=None, http: httpx.AsyncClient | None = None) -> Broker:
    audit = open_audit(settings.audit_file, sinks)
    def nag(tag: str, why: str) -> None:
        for p in later:
            p.notice(f"policy-{tag}", f"policy release {tag} refused: {why}")

    later: list[PushGrants] = []  # the push tier is built below; a refused release is posted through it once it exists
    source = PolicySource(None, pathlib.Path(settings.state_path).with_name("policy"), pin=settings.policy_pin, audit=audit.write,
                          nag=nag) if settings.policy_source else None
    life = Lifecycle(settings.state_path, settings.policy_path, source=source)
    audit.version = lambda: life.policy().version()
    store = RequestStore()
    key = normalize_pem(pathlib.Path(settings.reader_key_path).read_text())
    try:
        check_key(key)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    def client_id(role: str, env: str | None):
        """The policy's App id wins over the deployment's (a policy change is picked up without a restart)."""
        return lambda: getattr(life.policy().github_apps, role).client_id or env or ""

    if not client_id("reader", settings.reader_client_id)():
        raise SystemExit("the reader App's client id is not set: put " + path(Policy, "github_apps.reader.client_id") + " in the policy"
                         + (" (a first start from releases needs TG_GITHUB_APP_READER_CLIENT_ID too)" if source else ""))
    client = http or httpx.AsyncClient(timeout=10.0)
    app = App(client_id("reader", settings.reader_client_id), key, client, base=settings.github_api, audit=audit)
    if source:
        assert settings.policy_repo  # from_env requires it with TG_POLICY_SOURCE
        source.bind_api(GitHubReleaseApi(settings.policy_repo, release_getter(app, settings.policy_repo, client, settings.github_api)))
    installed = Installed()  # filled by the standing refresh; `implied` policy is checked against it

    def active() -> PolicyView:
        return life.policy().bind(installed)

    ledger = Ledger(str(pathlib.Path(settings.state_path).with_name("read-tokens.json")), app, audit)
    grants = Grants(app, store, active, audit, ledger=ledger)
    pusher = pushes = hardens = None
    if settings.pusher_key_path and client_id("pusher", settings.pusher_client_id)():
        pkey = normalize_pem(pathlib.Path(settings.pusher_key_path).read_text())
        try:
            check_key(pkey)
        except ValueError as e:
            raise SystemExit(str(e)) from None
        pusher = App(client_id("pusher", settings.pusher_client_id), pkey, http or httpx.AsyncClient(timeout=10.0),
                     base=settings.github_api, audit=audit)
        push_path = settings.push_tokens_path or str(pathlib.Path(settings.state_path).with_name("push-tokens.json"))
        pushes = PushGrants(pusher, active, audit, Ledger(push_path, pusher, audit), paused=lambda: life.stopped)
        later.append(pushes)
        hardens = Hardens(pushes, active)  # read-only; onboarding is ta-policy/tools/repo_onboard.py (A14)
    apps = {"reader": app, **({"pusher": pusher} if pusher else {})}

    def expect(name: str) -> dict[str, str]:
        return READ_PERMS if name == "reader" else {**PUSH_PERMS, **(CI_READ if active().ci_read_any() else {})}

    watch = Watch(apps, expect, audit)
    for n, a in apps.items():
        a.on_refused = lambda n=n: watch.poke(n)
    keys = None
    if settings.operator_github_users:
        keys = KeyRefresher(http or httpx.AsyncClient(timeout=10.0), list(settings.operator_github_users),
                            settings.operator_keys_path, audit, base=settings.github_web)
    return Broker(
        policy=active,
        store=store,
        audit=audit,
        auth=auth or TokenReview(
            settings.audience, settings.kube_api, None,
            pathlib.Path(settings.kube_token_path), pathlib.Path(settings.kube_ca_path)),
        sandbox_identity=settings.sandbox_identity,
        controller_identity=settings.controller_identity,
        standing=StandingRead(app, active, audit, paused=lambda: life.stopped, ledger=ledger, installed=installed),
        grants=grants,
        life=life,
        app=app,
        pusher=pusher,
        pushes=pushes,
        hardens=hardens,
        watch=watch,
        keys=keys,
    )


def bind_admin(path: pathlib.Path) -> socket.socket:
    """The admin socket is 0660 and group `tgadmin` (shared with the sshd container), not the 0666
    uvicorn would give it: only the two containers of the pod can reach the operator API."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    os.chmod(path, 0o660)
    with contextlib.suppress(KeyError, OSError):  # no such group outside the image (tests)
        os.chown(path, -1, grp.getgrnam("tgadmin").gr_gid)
    return s


async def watch_policy(b: Broker) -> None:
    while True:
        try:
            await apply_policy(b)
        except Exception as e:  # noqa: BLE001 - a failed look must not end the watcher
            b.audit.write("refused", level="policy", reason=str(e)[:200])
        await asyncio.sleep(POLICY_POLL)


async def run(settings: Settings) -> None:
    b = build(settings)
    b.audit.write("start", contract=1)
    if b.life and b.life._source:
        asyncio.get_running_loop().create_task(b.life._source.run())  # polls GitHub; `watch_policy` applies what it finds
    assert b.grants
    await b.grants.sweep()  # read tokens a previous run left at GitHub die before anything is served
    if b.pushes:
        await b.pushes.sweep()  # and so do push tokens
    sock = pathlib.Path(settings.admin_socket)
    sock.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        sock.unlink()
    tcp = uvicorn.Server(uvicorn.Config(
        sandbox_app(b), host=settings.listen_host, port=settings.listen_port, log_level="warning"))
    admin_sock = bind_admin(sock)  # held for the life of the process
    admin = uvicorn.Server(uvicorn.Config(admin_app(b), fd=admin_sock.fileno(), log_level="warning"))
    assert b.standing and b.grants  # build() always wires both
    tasks = [asyncio.create_task(b.standing.run()), asyncio.create_task(b.grants.run()),
             asyncio.create_task(watch_policy(b))]
    if b.pushes:
        tasks.append(asyncio.create_task(b.pushes.run()))
    if b.keys:
        tasks.append(asyncio.create_task(b.keys.run()))
    if b.watch:
        tasks.append(asyncio.create_task(b.watch.run()))
    try:
        await asyncio.gather(tcp.serve(), admin.serve())
    finally:
        for t in tasks:
            t.cancel()


def main() -> None:
    asyncio.run(run(Settings.from_env(os.environ)))
