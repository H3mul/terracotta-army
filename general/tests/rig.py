"""A broker wired to the fake GitHub, with a policy tree on disk the test can rewrite (the shape the daemon builds)."""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from factory import write_tree
from fake_github import FakeGitHub, new_keypair

from terracotta_general import CONTRACT_VERSION
from terracotta_general.audit import AuditLog
from terracotta_general.broker import Broker
from terracotta_general.github import App
from terracotta_general.ledger import Ledger
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.notices import Notices
from terracotta_general.reads import ReadTokens

PRIV, PUB = new_keypair()
SANDBOX = "system:serviceaccount:ws:sandbox"
H = {"X-Contract-Version": str(CONTRACT_VERSION), "Authorization": "Bearer good"}


class Auth:
    async def identify(self, t):
        return SANDBOX if t == "good" else "ctrl" if t == "ctl" else None


@dataclass
class Rig:
    broker: Broker
    fake: FakeGitHub
    life: Lifecycle
    buf: io.StringIO
    tree: Path

    def write(self, broker: dict[str, Any] | None = None, **repos: dict[str, Any]) -> None:
        """Replace the policy tree on disk (the broker applies it at the next `reload()` or `apply_policy`)."""
        for f in (self.tree / "repos").glob("*.yaml"):
            f.unlink()
        write_tree(self.tree, broker, **repos)


def make_rig(tmp_path: Path, broker: dict[str, Any] | None = None, installs: dict[int, tuple[str, list[str]]] | None = None,
             pusher: bool = False, sinks: list | None = None, **repos: dict[str, Any]) -> Rig:
    fake = FakeGitHub(PUB, installs or {1: ("octo", ["mine", "other", "third"])})
    buf = io.StringIO()
    fake.audit_buf = buf  # type: ignore[attr-defined]
    audit = AuditLog(buf, *(sinks or []))
    tree = write_tree(tmp_path / "policy", broker, **repos)
    life = Lifecycle(str(tmp_path / "s.json"), str(tree))
    app = App(fake.client_id, PRIV, fake.client(), audit=audit)
    reads = ReadTokens(app, life.policy, audit, Ledger(None, app, audit), paused=lambda: life.stopped)
    push = App(fake.client_id, PRIV, fake.client(), audit=audit) if pusher else None
    notices = Notices(push, life.policy, audit) if push else None
    b = Broker(life.policy, audit, Auth(), SANDBOX, reads, life, app, pusher=push, notices=notices)
    return Rig(b, fake, life, buf, tree)
