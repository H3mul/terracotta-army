"""CI check: gate policy support is tested (G13). Collects the `covers` markers from general/tests without running them."""

import json
import os
import pathlib
import subprocess
import sys

import pytest
from policy_coverage import gaps, vocabulary

ROOT = pathlib.Path(__file__).parents[2]
HERE = pathlib.Path(__file__).parent


def collected(tmp_path) -> list[dict]:
    out = tmp_path / "covers.json"
    env = {**os.environ, "COVERS_OUT": str(out), "PYTHONPATH": str(HERE)}
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "covers_plugin",
                        str(ROOT / "general/tests"), "-p", "no:cacheprovider"],
                       cwd=ROOT / "general", env=env, capture_output=True, text=True, check=False)
    assert out.exists(), r.stdout[-2000:] + r.stderr[-2000:]
    return json.loads(out.read_text())


def test_every_gate_policy_feature_has_tests(tmp_path):
    problems = gaps(vocabulary(), collected(tmp_path))
    assert not problems, "\n" + "\n".join(problems)


# The check itself: it must fail when support grows without tests.
VOCAB = {"rule": {"r1": {"accept/unit", "refuse/unit"}}, "event": {"e1": {"any"}}, "policy-key": {}, "load-rejection": {}}
FULL = [{"ids": ["r1"], "case": "accept", "layer": "unit", "test": "t"}, {"ids": ["r1"], "case": "refuse", "layer": "unit", "test": "t"},
        {"ids": ["e1"], "case": "any", "layer": "unit", "test": "t"}]


def test_check_passes_when_everything_is_covered():
    assert gaps(VOCAB, FULL) == []


def test_check_fails_on_a_new_rule_without_a_test():
    v = {**VOCAB, "rule": {**VOCAB["rule"], "new-rule": {"accept/unit", "refuse/unit"}}}
    assert any("new-rule" in p for p in gaps(v, FULL))


def test_check_fails_when_only_one_side_is_tested():
    assert any("refuse/unit" in p for p in gaps(VOCAB, [FULL[0], FULL[2]]))


def test_check_fails_on_an_untested_event_and_on_a_stale_marker():
    assert any("e1" in p for p in gaps(VOCAB, FULL[:2]))
    assert any("gone-rule" in p for p in gaps(VOCAB, [*FULL, {"ids": ["gone-rule"], "case": "refuse", "layer": "unit", "test": "t"}]))


@pytest.mark.parametrize("layer", ["unit", "git"])
def test_layers_are_distinct(layer):
    v = {"rule": {"r": {"refuse/git"}}, "event": {}, "policy-key": {}, "load-rejection": {}}
    marks = [{"ids": ["r"], "case": "refuse", "layer": "unit", "test": "t"}]
    assert gaps(v, marks) != [] or layer == "git"
