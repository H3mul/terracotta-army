"""Add repos to `write.push.allow` in the policy file by a text edit, so comments and layout survive."""

from __future__ import annotations

import yaml

from terracotta_general.policy import Policy


def _child(node: yaml.Node | None, key: str) -> yaml.Node | None:
    if not isinstance(node, yaml.MappingNode):
        return None
    return next((v for k, v in node.value if isinstance(k, yaml.ScalarNode) and k.value == key), None)


def add_allow(text: str, repos: list[str]) -> str | None:
    """The file with `repos` appended to `write.push.allow`; None if its shape is not one we can edit safely
    or the result would not load and allow every repo (the caller then puts a snippet in the PR instead)."""
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        return None
    push = _child(_child(root, "write"), "push")
    node = _child(push, "allow")
    if node is None and isinstance(push, yaml.MappingNode) and push.value and not push.flow_style:
        # no list yet (push only has other keys): start one under the last key, at the keys' indent
        lines = text.split("\n")
        first, last = push.value[0][0], push.value[-1][1]
        row = lines[first.start_mark.line]
        indent = row[:len(row) - len(row.lstrip())]
        at = last.end_mark.line + (0 if last.end_mark.column == 0 else 1)
        new = "\n".join([*lines[:at], f"{indent}allow:", *(f"{indent}  - {r}" for r in repos), *lines[at:]])
    elif not isinstance(node, yaml.SequenceNode):
        return None
    elif node.flow_style:
        items = [n.value for n in node.value if isinstance(n, yaml.ScalarNode)]
        new = text[:node.start_mark.index] + "[" + ", ".join(f"'{x}'" for x in [*items, *repos]) + "]" + text[node.end_mark.index:]
    else:
        lines = text.split("\n")
        last = node.value[-1]
        row = lines[last.start_mark.line]
        indent = row[:len(row) - len(row.lstrip())]
        at = last.end_mark.line + 1
        new = "\n".join([*lines[:at], *(f"{indent}- {r}" for r in repos), *lines[at:]])
    try:
        pol = Policy.load(new)
    except Exception:  # noqa: BLE001 - any loader refusal means do not edit
        return None
    return new if all(pol.push_eligible(r).allowed for r in repos) else None
