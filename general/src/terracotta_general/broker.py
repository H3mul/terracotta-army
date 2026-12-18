"""The broker's shared state, handed to both HTTP surfaces."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from terracotta_general.appcheck import Watch
from terracotta_general.audit import AuditLog
from terracotta_general.auth import Authenticator
from terracotta_general.github import App
from terracotta_general.keys import KeyRefresher
from terracotta_general.lifecycle import Lifecycle
from terracotta_general.notices import Notices
from terracotta_general.policy_tree.policyset import PolicySet
from terracotta_general.policy_tree.source import PolicySource
from terracotta_general.reads import ReadTokens


@dataclass
class Broker:
    policy: Callable[[], PolicySet]  # the active policy; a callable so activation can swap it
    audit: AuditLog
    auth: Authenticator
    sandbox_identity: str  # the one ServiceAccount allowed to call the sandbox API
    reads: ReadTokens | None = None
    life: Lifecycle | None = None
    app: App | None = None  # the reader App, for suspending installations
    keys: KeyRefresher | None = None  # None unless operator GitHub users are configured
    controller_identity: str | None = None  # None: /c/v1 refuses everyone
    gate_identity: str | None = None  # None: /s/v1 refuses everyone
    policy_source: PolicySource | None = None  # the release source, when the policy comes from releases: the gate takes its policy from here
    budget: dict | None = None  # the gate's last counters report (+ `received`): shown as the remaining budget
    pusher: App | None = None  # the Pusher App (has the key); None unless configured
    notices: Notices | None = None  # PR notices; needs the Pusher App
    watch: Watch | None = None  # runtime feedback on the Apps' setup
    refusals: list[int] = field(default_factory=lambda: [0, 0, 0])  # [minute, audited this minute, suppressed]
