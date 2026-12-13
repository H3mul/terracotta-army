"""The gate's operator control socket (ta-git-gate 7.17): show and reset the push counters from inside the gate pod.

A unix socket in the pod (mode 0600, owned by the gate's uid), not a network port: there is no route to it from the workspace
namespace, and `kubectl exec` into the pod is the way in. A reset is audited as `gate-budget-reset` with the caller's uid.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
from typing import Any

from terracotta_general.audit import AuditLog
from terracotta_general.gate.app import Budget

DEFAULT_SOCKET = "/var/lib/terracotta-gate/control.sock"  # in the cache directory, the one place the gate can always write


async def serve(path: str, budget: Budget, audit: AuditLog) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            uid = struct.unpack("3i", writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]
            msg = json.loads(await asyncio.wait_for(reader.readline(), 10))
            if msg.get("op") == "show":
                reply: dict[str, Any] = {"ok": True, **budget.show()}
            elif msg.get("op") == "reset" and isinstance(msg.get("repo"), (str, type(None))):
                repo = (msg["repo"] or "").lower() or None
                n = budget.reset(repo)
                audit.write("gate-budget-reset", repo=repo or "all", uid=uid, reason=f"cleared {n} counted push(es)")
                reply = {"ok": True, "cleared": n}
            else:
                reply = {"ok": False, "error": "op must be show or reset"}
        except (TimeoutError, ValueError, OSError) as e:
            reply = {"ok": False, "error": e.__class__.__name__}
        writer.write(json.dumps(reply).encode() + b"\n")
        await writer.drain()
        writer.close()

    if os.path.exists(path):
        os.unlink(path)  # a stale socket from the last run
    old = os.umask(0o177)  # created 0600: never briefly wider
    try:
        server = await asyncio.start_unix_server(handle, path=path)
    finally:
        os.umask(old)
    return server


async def ask(path: str, msg: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(json.dumps(msg).encode() + b"\n")
    await writer.drain()
    out: dict[str, Any] = json.loads(await reader.readline())
    writer.close()
    return out
