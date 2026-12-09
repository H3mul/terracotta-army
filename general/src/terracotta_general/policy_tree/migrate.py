"""Old single-file policy (+ `critical.toml`) to a tree (ta-policy-tree T8 step one: a pure shape change), and the check that it is one.

The old files are the input of record. A repo the old files made critical for the sweep only (in `critical.toml`, not in `write.push.critical`)
becomes a `critical` file plus a `push.deny` entry, so the new tree never grants a push the old policy did not.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
import warnings
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from terracotta_general.policy import Policy
from terracotta_general.policy_tree.models import path
from terracotta_general.policy_tree.policyset import PolicySet

ROOT_HEADER = "# yaml-language-server: $schema=../schema/root.schema.json\n"
REPO_HEADER = "# yaml-language-server: $schema=../../../schema/repo.schema.json\n"
# Old gate entries were free to create, update, force-push and delete under the namespace: that is what the list form meant.
GATE_DEFAULTS = {"refs": ["ta/**"], "protected": ["$default"], "force": True, "delete": True}


class MigrationError(ValueError):
    pass


def subst(text: str, admin: str | None) -> str:
    """Resolve the deployment placeholders of the old file; one that stays unresolved is an error."""
    if admin is not None:
        text = text.replace("${TA_ADMIN,,}", admin.lower()).replace("${TA_ADMIN}", admin)
    if left := re.findall(r"\$\{[^}]*\}", text):
        raise MigrationError(f"{left[0]} is a deployment placeholder the tree cannot carry: pass --admin <login> to resolve it")
    return text


def migrate(broker_text: str, critical_toml: str | None = None, admin: str | None = None) -> dict[str, dict[str, Any]]:
    """`{relative path: file content as a dict}` for one tree: `broker.yaml` and `repos/<owner>/<repo>.yaml`."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the `apps:` alias is migrated here, so its warning is noise
        old = Policy.load(subst(broker_text, admin))
    toml = tomllib.loads(subst(critical_toml, admin)) if critical_toml else {}
    if "defaults" in toml or "admin" in toml:
        raise MigrationError("critical.toml [defaults] and [admin] have no home in the tree yet: set them per repo before migrating")
    p = old.write.push
    sweep = {r.pop("name").lower(): r for r in map(dict, toml.get("repo", []))}
    if loose := [c for c in old.critical if c.lower() not in set(p.critical) | set(sweep)]:
        raise MigrationError(f"`critical:` lists {loose[0]}, which is neither in {path(Policy, "write.push.critical")} nor in critical.toml: a critical repo needs a file, and a pattern cannot be one")
    push_deny = list(p.deny)
    files: dict[str, dict[str, Any]] = {}

    def put(repo: str, data: dict[str, Any]) -> None:
        files[f"repos/{repo}.yaml"] = {"schema": 1, **data}

    for r in p.allow:
        put(r.lower(), {"tier": "standard", **({"accept_ci": True} if _hit(p.accept_ci, r) else {})})
    for r in p.gate:
        put(r, {"tier": "gate"})
    for r in sorted(set(p.critical) | set(sweep)):
        d: dict[str, Any] = {"tier": "critical"}
        if wf := p.static_workflows.get(r):
            d["static_workflows"] = wf
        if sweep.get(r):
            d["hardening"] = sweep[r]
        if r not in p.critical and r not in push_deny:
            push_deny.append(r)  # sweep-only: the old policy gave it no push, so say so
        put(r, d)
    if p.policy is not None:
        put(p.policy.repo, {"tier": "policy", "paths": p.policy.paths})
    root: dict[str, Any] = {
        "schema": 1,
        **{k: v for k, v in {
            "github_apps": old.github_apps.model_dump(exclude_defaults=True),
            "read": old.read.model_dump(exclude_defaults=True),
            "deny": old.write.deny,
            "push": {"deny": push_deny, "ci_merge": p.ci_merge, "profile": p.profile.model_dump(exclude_defaults=True),
                     **p.model_dump(include={"per_repo_per_day", "per_day", "max_concurrent", "ci_read"}, exclude_defaults=True)},
            "limits": old.limits.model_dump(exclude_defaults=True),
            "notify": old.notify.model_dump(exclude_defaults=True),
        }.items() if v},
        "gate": {"defaults": GATE_DEFAULTS},
    }
    root["push"] = {k: v for k, v in root.get("push", {}).items() if v not in ([], {})}
    root = {k: v for k, v in root.items() if v != {}}
    return {"broker.yaml": root, **files}


def _hit(patterns: list[str], repo: str) -> bool:
    return any(fnmatch.fnmatchcase(repo.lower(), x.lower()) for x in patterns)


def write_tree(files: dict[str, dict[str, Any]], out: Path) -> None:
    for rel, data in files.items():
        f = out / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text((ROOT_HEADER if rel == "broker.yaml" else REPO_HEADER) + yaml.safe_dump(data, sort_keys=False, default_flow_style=False))


def _sample(patterns: Iterable[str]) -> set[str]:
    return {re.sub(r"[*?]", "x", re.sub(r"\[[^\]]*\]", "x", p)).lower() for p in patterns}


def compare(old: Policy, new: PolicySet, extra: Iterable[str] = (), *, sweep_only: Iterable[str] = ()) -> list[str]:
    """Differences between the old policy and the migrated set over every named repo, a sample drawn from every pattern, and `extra`.
    `sweep_only` repos are expected to differ only in being critical now: wildcard read patterns no longer reach them, and their (denied) push kind."""
    w, r = old.write, old.read
    pats = [*r.standing.allow, *r.standing.deny, *r.adhoc.allow, *w.deny, *w.push.deny, *w.push.ci_merge, *w.push.accept_ci,
            *(x for n in old.notify.routes for x in n.repos)]
    repos = sorted(_sample(pats) | {x.lower() for x in (*w.push.allow, *w.push.critical, *w.push.gate, *old.critical, *extra)} | {"zz-nobody/none"})
    sweep = {s.lower() for s in sweep_only}
    out = []
    for repo in repos:
        for name, args in (("decide", (repo, "standing")), ("decide", (repo, "read")), ("push_eligible", (repo,)), ("gate_eligible", (repo,))):
            a, b = getattr(old, name)(*args), getattr(new, name)(*args)
            if (a.allowed, a.ttl_default, a.ttl_max) != (b.allowed, b.ttl_default, b.ttl_max) and not (repo in sweep and name == "decide"):
                out.append(f"{repo}: {name}{args[1:]}: old {a.allowed} ({a.reason}), new {b.allowed} ({b.reason})")
        for name in ("push_kind", "ci_accepted", "ci_merge", "notify_channel", "adhoc_permitted"):
            if (a := getattr(old, name)(repo)) != (b := getattr(new, name)(repo)) and not (repo in sweep and name in ("adhoc_permitted", "push_kind")):
                out.append(f"{repo}: {name}: old {a!r}, new {b!r}")
    return out
