"""T9/6.4: the closed vocabularies in contract/openapi.yaml are the code's enums, not a second copy."""

from pathlib import Path

import yaml

from terracotta_general.api import Eligibility

SPEC = yaml.safe_load((Path(__file__).parents[2] / "contract" / "openapi.yaml").read_text())


def _enums(node, key):
    if isinstance(node, dict):
        if key in node and isinstance(node[key], dict) and "enum" in node[key]:
            yield node[key]["enum"]
        for v in node.values():
            yield from _enums(v, key)
    elif isinstance(node, list):
        for v in node:
            yield from _enums(v, key)


def test_eligibility_reason_enum_matches_code():
    found = list(_enums(SPEC, "reason"))
    assert found, "no `reason` enum in the contract"
    assert all(sorted(e) == sorted(Eligibility) for e in found)


def test_kind_enum_is_the_gate():
    found = list(_enums(SPEC, "kind"))
    assert found and all(e == ["gate"] for e in found)  # a repo is served by the gate or not at all (ta-policy-tree 10.4)
