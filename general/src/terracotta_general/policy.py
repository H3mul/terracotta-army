"""What every policy module shares: durations, the duplicate-refusing YAML loader, the strict model base and the decision type.

The policy itself is the tree of documents in `policy_tree` (`PolicySet`); nothing here names a policy key.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

import yaml
from pydantic import BaseModel, ConfigDict

from terracotta_general.repo import parse_repo

_TTL = re.compile(r"^(\d+)([smh])$")
_UNIT = {"s": 1, "m": 60, "h": 3600}


def parse_ttl(value: str) -> int:
    """`30m` -> 1800. Only s/m/h, positive, no compound forms."""
    m = _TTL.fullmatch(value.strip())
    if not m or int(m.group(1)) == 0:
        raise ValueError(f"not a duration: {value!r} (use e.g. 90s, 30m, 2h)")
    return int(m.group(1)) * _UNIT[m.group(2)]


class _UniqueKeys(yaml.SafeLoader):
    """SafeLoader that refuses a repeated mapping key: the last one would silently win."""


def _no_duplicates(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[object, object]:
    seen: set[object] = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=True)
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Code(StrEnum):
    """Why a decision came out as it did. Callers branch on this, never on `Decision.reason` (display text only)."""

    ALLOWED = "allowed"
    DENIED = "denied"  # a member whose grant is switched off
    NOT_LISTED = "not_listed"  # no GitRepo document names it: membership is explicit


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    code: Code
    ttl: int | None = None  # seconds a read credential lives, when allowed


def parse_remote_repo(remote: str) -> str:
    """`github.com/Owner/Name` -> `owner/name`. Only github.com is a remote today."""
    host, _, rest = remote.partition("/")
    if host.lower() != "github.com":
        raise ValueError(f"{remote!r} is not github.com/owner/name")
    return parse_repo(rest).lower()
