"""The mise config for a list of approved workspace tools (ta-policy-tree T13): what `ws tool sync` writes and what the policy CI installs.

`workspace/bin/ws` carries a copy of this renderer (the workspace image has no engine); a test keeps the two byte-identical.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any


def mise_toml(tools: Iterable[dict[str, Any]]) -> str:
    """`tools`: the items `PolicySet.workspace_tools()` returns (`spec`, `version`, `sha256`). A github tool carries its checksums as `platforms`."""
    lines = ["# Generated from the policy's WorkspaceTool documents by `ws tool sync`; do not edit.", ""]
    plain = [t for t in tools if not t["spec"].startswith("github:")]
    gh = [t for t in tools if t["spec"].startswith("github:")]
    if plain:
        lines.append("[tools]")
        lines += [f"{json.dumps(t['spec'])} = {json.dumps(t['version'])}" for t in sorted(plain, key=lambda t: t["spec"])]
        lines.append("")
    for t in sorted(gh, key=lambda t: t["spec"]):
        sums = ", ".join(f"{p} = {{ checksum = {json.dumps('sha256:' + h)} }}" for p, h in sorted(t["sha256"].items()))
        lines += [f"[tools.{json.dumps(t['spec'])}]", f"version = {json.dumps(t['version'])}", f"platforms = {{ {sums} }}", ""]
    return "\n".join(lines)
