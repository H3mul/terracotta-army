import pytest

from terracotta_general.policy import Policy


def load(body):
    return Policy.load(body)


@pytest.mark.covers("write.push.gate")
def test_gate_entry_loads_and_is_eligible_but_not_a_token_repo():
    p = load("write: {push: {allow: [octo/a], gate: [Octo/Spec]}}")
    assert p.write.push.gate == ["octo/spec"]
    assert p.gate_eligible("OCTO/spec").allowed
    assert not p.gate_eligible("octo/a").allowed
    assert not p.push_eligible("octo/spec").allowed          # a gate repo never gets a workspace token


def test_default_has_no_gate_repos():
    assert not load("{}").gate_eligible("octo/spec").allowed


@pytest.mark.parametrize("body,rule", [
    pytest.param("write: {push: {gate: ['octo/*']}}", "gate-exact", marks=pytest.mark.covers("gate-exact", case="refuse")),
    pytest.param("write: {push: {gate: [octo]}}", "gate-exact", marks=pytest.mark.covers("gate-exact", case="refuse")),
    pytest.param("write: {push: {gate: [' octo/x']}}", "gate-exact", marks=pytest.mark.covers("gate-exact", case="refuse")),
    pytest.param("write: {push: {allow: [octo/x], gate: [octo/x]}}", "gate-in-push-list", marks=pytest.mark.covers("gate-in-push-list", case="refuse")),
    pytest.param("write: {push: {allow: [Octo/X], gate: [octo/x]}}", "gate-in-push-list", marks=pytest.mark.covers("gate-in-push-list", case="refuse")),
    pytest.param("critical: [octo/x]\nwrite: {push: {critical: [octo/x], gate: [octo/x]}}", "gate-in-push-list", marks=pytest.mark.covers("gate-in-push-list", case="refuse")),
    pytest.param("write: {push: {policy: {repo: octo/x}, gate: [octo/x]}}", "gate-in-push-list", marks=pytest.mark.covers("gate-in-push-list", case="refuse")),
    pytest.param("critical: [octo/x]\nwrite: {push: {gate: [octo/x]}}", "gate-critical", marks=pytest.mark.covers("gate-critical", case="refuse")),
    pytest.param("write: {deny: ['octo/*'], push: {gate: [octo/x]}}", "gate-denied", marks=pytest.mark.covers("gate-denied", case="refuse")),
    pytest.param("write: {push: {deny: [octo/x], gate: [octo/x]}}", "gate-denied", marks=pytest.mark.covers("gate-denied", case="refuse")),
])
def test_loader_rejections(body, rule):
    with pytest.raises(ValueError, match=rule):
        load(body)



def test_ci_merge_matches_patterns_and_defaults_off():
    p = load("write: {push: {ci_merge: ['Octo/openspec', 'org/*-specs']}}")
    assert p.ci_merge("octo/OpenSpec") and p.ci_merge("org/x-specs") and not p.ci_merge("octo/other")
    assert not load("{}").ci_merge("octo/openspec")


def test_ci_merge_never_reaches_a_critical_repo():
    with pytest.raises(ValueError, match="ci-merge-critical"):
        load("critical: [octo/x]\nwrite: {push: {ci_merge: ['octo/*']}}")
    with pytest.raises(ValueError, match="ci-merge-critical"):
        load("critical: [octo/x]\nwrite: {push: {ci_merge: [octo/x]}}")
