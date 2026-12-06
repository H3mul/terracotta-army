import yaml

from terracotta_general.policy import Policy
from terracotta_general.policy_edit import add_allow

BLOCK = "# top\nwrite:\n  push:\n    allow:\n      - octo/old  # keep me\n      - octo/older\n    per_day: 5\n"


def test_block_list_gets_lines_and_keeps_comments():
    out = add_allow(BLOCK, ["octo/a", "octo/b"])
    assert out == BLOCK.replace("      - octo/older\n", "      - octo/older\n      - octo/a\n      - octo/b\n")
    assert "# keep me" in out and Policy.load(out).push_eligible("octo/b").allowed


def test_flow_list_is_extended_in_place():
    out = add_allow("write: {push: {allow: ['octo/old'], per_day: 5}}\n", ["octo/a"])
    assert yaml.safe_load(out)["write"]["push"]["allow"] == ["octo/old", "octo/a"]
    assert add_allow("write: {push: {allow: []}}", ["octo/a"]) == "write: {push: {allow: ['octo/a']}}"


def test_unfamiliar_shapes_are_not_edited():
    for text in ("read: {}\n", "write: {push: {}}\n", "write:\n  push:\n    allow:\n", ": : :", "write: {push: {allow: [x"):
        assert add_allow(text, ["octo/a"]) is None


def test_result_must_still_load_and_allow_the_repo():
    assert add_allow("critical: ['octo/a']\nwrite: {push: {allow: ['octo/x']}}", ["octo/a"]) is None


def test_creates_the_allow_list_when_push_has_only_other_keys():
    src = open("/home/hemul/dev/ta-policy/deploy/broker.yaml").read() if False else """write:
  allow: ["octo/a"]
  push:
    # comment
    ci_read: true
limits:
  grants_per_day: 20
"""
    out = add_allow(src, ["octo/b"])
    assert out and "    allow:\n      - octo/b\n" in out and out.count("limits:") == 1
