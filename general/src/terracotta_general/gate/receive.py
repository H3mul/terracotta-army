"""One push through `git receive-pack`, with the gate as the only party that decides (G3).

receive-pack parses the client's pack in a subprocess that has no token. Its `pre-receive` hook only forwards
the ref commands over a per-request unix socket; this module validates them, pushes to GitHub with its own
refspec, writes the audit records, and answers. A refusal (ours or GitHub's) rejects the client's push.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from terracotta_general.audit import AuditLog
from terracotta_general.gate.gitrun import Result, config_env, git
from terracotta_general.gate.scope import check_scope
from terracotta_general.gate.upstream import Upstream
from terracotta_general.gate.validator import Gate, RefUpdate, check

MAX_PUSH = 256 * 1024 * 1024
SCOPE_TIMEOUT = 120.0


def install_hooks(root: Path) -> Path:
    """The only hooks directory receive-pack is pointed at: a single `pre-receive` that runs hook.py."""
    d = root / "hooks"
    d.mkdir(parents=True, exist_ok=True)
    hook = d / "pre-receive"
    hook.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -m terracotta_general.gate.hook\n')
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
    return d


class Receive:
    def __init__(self, upstream: Upstream, audit: AuditLog, hooks: Path, gate_for: Callable[[str], Gate], max_push: int = MAX_PUSH):
        """`gate_for(repo)` is the repo's resolved gate policy (G16)."""
        self._up, self._audit, self._hooks, self._max, self._gate_for = upstream, audit, hooks, max_push, gate_for
        self.pushed: dict[tuple[str, str], float] = {}  # (repo, branch) -> when the gate last pushed it (G7); lost on restart

    def gate(self, repo: str) -> Gate:
        return self._gate_for(repo)

    def _log(self, event: str, repo: str, caller: str, u: RefUpdate, reason: str = "", entries: dict[str, str] | None = None,
             widened: int | None = None) -> None:
        f: dict[str, str | int] = {"repo": repo, "ref": u.ref[:200], "old": u.old[:64], "new": u.new[:64], "caller": caller}
        if reason:
            f["reason"] = reason[:200]  # a refusal: the rule id
        if entries is not None and (entry := entries.get(u.ref)):
            f["entry"] = entry[:200]  # the policy's `allowed_refs` entry that let the ref through
        if widened is not None:
            f["widened"] = widened
        self._audit.write(event, **f)

    async def advertise(self, cache_dir: Path) -> bytes:
        r = await git("receive-pack", "--stateless-rpc", "--advertise-refs", str(cache_dir))
        return r.out

    async def receive(self, repo: str, cache_dir: Path, body: bytes, caller: str) -> Result:
        sockdir = Path(tempfile.mkdtemp(prefix="gate-"))
        sockpath = sockdir / "s"
        accepted: list[bool] = []

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                msg = json.loads(await asyncio.wait_for(reader.readline(), 30))
                reply = await self._decide(repo, cache_dir, msg, caller)
                accepted.append(bool(reply["ok"]))
            except Exception as e:  # noqa: BLE001 - whatever went wrong, the push is refused (and recorded)
                self._audit.write("gate-refused", repo=repo, caller=caller, reason=f"internal-error {e.__class__.__name__}")
                reply = {"ok": False, "messages": [f"gate: refused ({e.__class__.__name__})"]}
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_unix_server(serve, path=str(sockpath))
        try:
            env = {"GATE_SOCK": str(sockpath),
                   **config_env([("core.hooksPath", str(self._hooks)), ("receive.fsckObjects", "true"),
                                 ("receive.maxInputSize", str(self._max)), ("receive.denyDeleteCurrent", "true"),
                                 ("receive.advertisePushOptions", "false"), ("core.fsmonitor", "false")])}
            r = await git("receive-pack", "--stateless-rpc", str(cache_dir), env=env, stdin=body)
            return dataclasses.replace(r, accepted=bool(accepted and accepted[-1]))
        finally:
            server.close()
            await server.wait_closed()
            shutil.rmtree(sockdir, ignore_errors=True)

    async def _decide(self, repo: str, cache_dir: Path, msg: dict[str, Any], caller: str) -> dict[str, Any]:
        updates = [RefUpdate(o, n, r) for o, n, r in msg["cmds"]]
        gate = self._gate_for(repo)
        default = await self._up.default_branch(repo)
        verdict = check(updates, gate, default)
        if not verdict.ok:
            for u in updates:  # every ref command is recorded, the one that broke a rule and its siblings alike
                self._log("gate-refused", repo, caller, u, verdict.rule)
            return {"ok": False, "messages": [f"gate: push refused by rule {verdict.rule}: {verdict.reason} (run `ws repo policy` to see what this repo allows)"]}
        # The quarantine must be inside this repo's own object store: a hook peer may not point the push elsewhere.
        objs = (cache_dir / "objects").resolve()
        env = msg["env"]  # empty for a push with no pack (a delete): there is no quarantine
        obj, alts = env.get("GIT_OBJECT_DIRECTORY"), env.get("GIT_ALTERNATE_OBJECT_DIRECTORIES", "")
        if set(env) - {"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} or (
                obj is not None and not Path(obj).resolve().is_relative_to(objs)) or (
                alts and Path(alts).resolve() != objs) or (alts and obj is None):
            for u in updates:
                self._log("gate-refused", repo, caller, u, "bad-quarantine")
            return {"ok": False, "messages": ["gate: push refused (bad object directory)"]}
        scoped = await asyncio.wait_for(check_scope(updates, gate, default, cache_dir, {k: str(v) for k, v in env.items()}), SCOPE_TIMEOUT)  # a timeout is an internal error: refused and recorded
        if not scoped.ok:
            for u in updates:
                self._log("gate-refused", repo, caller, u, scoped.rule)
            return {"ok": False, "messages": [f"gate: push refused by rule {scoped.rule}: {scoped.reason} (run `ws repo policy` to see what this repo allows)"]}
        entries = dict(verdict.entries)
        r = await self._up.push(repo, cache_dir, updates, {k: str(v) for k, v in msg["env"].items()})
        if r.rc != 0:
            for u in updates:
                self._log("gate-upstream-refused", repo, caller, u, r.err.strip().splitlines()[-1] if r.err.strip() else "push failed", entries)
            tail = [ln for ln in r.err.splitlines() if ln.strip()][-3:]
            return {"ok": False, "messages": ["gate: GitHub refused the push (a branch changed upstream, or it was not allowed):", *tail]}
        for u in updates:
            # widened: the base `ta/**` profile would have refused this update, so only the repo's own entry let it through
            self._log("gate-push", repo, caller, u, entries=entries, widened=int(not check([u], Gate(), default).ok))
            if not u.deletes:
                self.pushed[(repo, u.ref.removeprefix("refs/heads/"))] = time.time()
        return {"ok": True, "messages": []}
