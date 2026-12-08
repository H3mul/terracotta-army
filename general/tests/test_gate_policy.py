import pytest

from terracotta_general.policy import Policy


def load(body):
    return Policy.load(body)


def test_gate_entry_loads_and_is_eligible_but_not_a_token_repo():
    p = load("write: {push: {allow: [octo/a], gate: [Octo/Spec]}}")
    assert p.write.push.gate == ["octo/spec"]
    assert p.gate_eligible("OCTO/spec").allowed
    assert not p.gate_eligible("octo/a").allowed
    assert not p.push_eligible("octo/spec").allowed          # a gate repo never gets a workspace token


def test_default_has_no_gate_repos():
    assert not load("{}").gate_eligible("octo/spec").allowed


@pytest.mark.parametrize("body,rule", [
    ("write: {push: {gate: ['octo/*']}}", "gate-exact"),
    ("write: {push: {gate: [octo]}}", "gate-exact"),
    ("write: {push: {gate: [' octo/x']}}", "gate-exact"),
    ("write: {push: {allow: [octo/x], gate: [octo/x]}}", "gate-in-push-list"),
    ("write: {push: {allow: [Octo/X], gate: [octo/x]}}", "gate-in-push-list"),
    ("critical: [octo/x]\nwrite: {push: {critical: [octo/x], gate: [octo/x]}}", "gate-in-push-list"),
    ("write: {push: {policy: {repo: octo/x}, gate: [octo/x]}}", "gate-in-push-list"),
    ("critical: [octo/x]\nwrite: {push: {gate: [octo/x]}}", "gate-critical"),
    ("write: {deny: ['octo/*'], push: {gate: [octo/x]}}", "gate-denied"),
    ("write: {push: {deny: [octo/x], gate: [octo/x]}}", "gate-denied"),
])
def test_loader_rejections(body, rule):
    with pytest.raises(ValueError, match=rule):
        load(body)

