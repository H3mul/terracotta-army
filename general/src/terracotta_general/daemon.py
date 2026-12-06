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
from terracotta_general.github import App, Writer, check_key, normalize_pem
from terracotta_general.grants import Grants
from terracotta_general.harden import Hardens
from terracotta_general.keys import KeyRefresher
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.policy import Installed, Policy
from terracotta_general.pushes import CI_READ, PUSH_PERMS, PushGrants
from terracotta_general.requests import RequestStore
from terracotta_general.standing import READ_PERMS, StandingRead
from terracotta_general.writes import WriteGrants

POLICY_POLL = 30.0  # seconds between looks at the mounted policy file


def build(settings: Settings, auth=None, sinks=None, http: httpx.AsyncClient | None = None) -> Broker:
    life = Lifecycle(settings.state_path, settings.policy_path)
    prev, seq, repaired = GENESIS, 0, False
    if sinks is None:
        sinks = [sys.stdout]
        if settings.audit_file:
            path = pathlib.Path(settings.audit_file)
            try:  # continue the previous run's chain; refuse to start on a broken one
                repaired = path.exists() and repair_tail(path)
                prev, seq = resume_point(path.read_text().splitlines()) if path.exists() else (GENESIS, 0)
            except AuditError as e:
                raise SystemExit(f"audit file {path} fails verification: {e}") from None
            sinks.append(open(path, "a"))  # noqa: SIM115 - lives for the process
    audit = AuditLog(*sinks, prev=prev, seq=seq)
    if repaired:
        audit.write("start", reason="audit file ended in a half-written record; it was cut off")
    store = RequestStore()
    key = normalize_pem(pathlib.Path(settings.reader_key_path).read_text())
    try:
        check_key(key)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    app = App(settings.reader_client_id, key,
              http or httpx.AsyncClient(timeout=10.0), base=settings.github_api, audit=audit)
    installed = Installed()  # filled by the standing refresh; `implied` policy is checked against it

    def active() -> Policy:
        return life.policy().bind(installed)

    ledger = Ledger(str(pathlib.Path(settings.state_path).with_name("read-tokens.json")), app, audit)
    grants = Grants(app, store, active, audit, ledger=ledger)
    writes = None
    if settings.writer_client_id and settings.writer_secret_path:
        writer = Writer(settings.writer_client_id,
                        pathlib.Path(settings.writer_secret_path).read_text().strip(),
                        http or httpx.AsyncClient(timeout=10.0), base=settings.github_api,
                        web=settings.github_web, audit=audit)
        tokens = settings.write_tokens_path or str(pathlib.Path(settings.state_path).with_name("write-tokens.json"))
        async def guard(repo: str) -> str | None:
            """A critical repo is only written to while its default branch is protected: a write token cannot
            be limited to a branch, so protection (merging needs the operator) is the backstop."""
            if not active().is_critical(repo):
                return None
            return None if await app.default_branch_protected(repo) is True else \
                "critical repo: its default branch must be protected (or protection could not be confirmed)"

        writes = WriteGrants(writer, store, active, audit, tokens, grants.spend, paused=lambda: life.stopped,
                            approvers=settings.operator_github_users, guard=guard)
    pusher = pushes = hardens = None
    if settings.pusher_client_id and settings.pusher_key_path:
        pkey = normalize_pem(pathlib.Path(settings.pusher_key_path).read_text())
        try:
            check_key(pkey)
        except ValueError as e:
            raise SystemExit(str(e)) from None
        pusher = App(settings.pusher_client_id, pkey, http or httpx.AsyncClient(timeout=10.0),
                     base=settings.github_api, audit=audit)
        push_path = settings.push_tokens_path or str(pathlib.Path(settings.state_path).with_name("push-tokens.json"))
        pushes = PushGrants(pusher, active, audit, Ledger(push_path, pusher, audit), paused=lambda: life.stopped,
                           attested_path=str(pathlib.Path(push_path).with_name("push-attested.json")))
        if writes:
            async def lookup(repo: str) -> int | None:
                return await app.repo_id(repo) or await pusher.repo_id(repo)

            async def reader_installation(owner: str):
                return next((i for i in await app.installations() if i.login.lower() == owner.lower() and not i.suspended), None)

            hardens = Hardens(writer, pushes, active, audit, paused=lambda: life.stopped,
                              approvers=settings.operator_github_users, lookup=lookup,
                              policy_repo=settings.policy_repo or "", policy_file=settings.policy_file,
                              device_flow=settings.onboard_device_flow, reader_installation=reader_installation)  # D21: off, onboarding is scripts/onboard.sh on local gh
    apps = {"reader": app, **({"pusher": pusher} if pusher else {})}

    def expect(name: str) -> dict[str, str]:
        return READ_PERMS if name == "reader" else {**PUSH_PERMS, **(CI_READ if active().write.push.ci_read else {})}

    watch = Watch(apps, expect, audit)
    for n, a in apps.items():
        a.on_refused = lambda n=n: watch.poke(n)
    if writes:
        writer.on_scoped = watch.admin_result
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
        writes=writes,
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
    if b.writes:
        tasks.append(asyncio.create_task(b.writes.run()))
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
