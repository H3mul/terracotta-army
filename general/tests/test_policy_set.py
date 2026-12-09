"""ta-policy-tree 2.3: PolicySet answers what the single-file Policy answers, from per-repo indexes and the root's rules."""

from __future__ import annotations

import pytest
from factory import policy_set

from terracotta_general.policy import Level, Tier
from terracotta_general.policy_tree.loader import TreeError
from terracotta_general.policy_tree.policyset import PolicySet

READ = {"read": {"standing": {"allow": ["Octo/*", "other/one"], "deny": ["octo/secrets-*"]}, "adhoc": {"allow": ["octo/*", "friend/*"], "max_ttl": "4h"}}, "deny": ["octo/prod"]}


def test_standing_case_insensitive_and_deny_wins():
    p = policy_set(READ)
    assert p.decide("OCTO/app", "standing").allowed
    d = p.decide("octo/secrets-x", "standing")
    assert not d.allowed and "secrets-*" in d.reason
    assert not p.decide("nobody/x", "standing").allowed


def test_adhoc_only_for_non_standing_and_ttl_is_clamped():
    p = policy_set(READ)
    assert not p.decide("octo/app", Level.READ).allowed and p.decide("friend/x", Level.READ).allowed
    assert not p.decide("octo/secrets-x", Level.READ).allowed
    assert p.clamp_ttl(Level.READ, None, "friend/x") == 4 * 3600 and p.clamp_ttl(Level.READ, "10h", "friend/x") == 4 * 3600
    with pytest.raises(PermissionError):
        p.clamp_ttl(Level.READ, "5m", "nobody/x")


def test_empty_root_denies_everything():
    p = policy_set()
    assert not p.decide("a/b", "standing").allowed and not p.push_eligible("a/b").allowed and not p.gate_eligible("a/b").allowed


def test_a_repo_files_standing_replaces_the_root_rules_for_that_repo():
    p = policy_set(READ, **{"octo/in": {"tier": "standard", "standing": True}, "octo/out": {"tier": "standard", "standing": False}, "elsewhere/x": {"tier": "standard", "standing": True}})
    assert p.decide("elsewhere/x", "standing").allowed          # no root pattern matches: the file is the entry
    assert not p.decide("octo/out", "standing").allowed         # a root wildcard matches: the file says no
    assert p.decide("octo/out", "read").allowed                 # ad hoc is still the root's
    assert p.decide("octo/in", "standing").allowed
    assert not policy_set(READ, **{"octo/secrets-y": {"tier": "standard", "standing": True}}).decide("octo/secrets-y", "standing").allowed  # deny wins


IMPLIED = {"read": {"standing": {"allow": ["octo/ta-policy"], "deny": ["octo/secret"]}, "implied": True}}
INSTALLED = ("elsewhere/x", "octo/new", "octo/secret", "octo/openspec", "octo/ta-policy")


def test_implied_needs_the_install_info_and_skips_critical_and_denied():
    p = policy_set(IMPLIED, **{"octo/openspec": {"tier": "critical"}}).bind(lambda r: r in INSTALLED)
    assert "implied" in p.decide("octo/new", "standing").reason
    assert not p.decide("octo/other", "standing").allowed and not p.decide("octo/secret", "standing").allowed
    d = p.decide("octo/openspec", "standing")
    assert not d.allowed and "critical" in d.reason
    assert p.decide("octo/ta-policy", "standing").allowed
    assert not policy_set(IMPLIED).decide("octo/new", "standing").allowed  # not bound: nothing is known


def test_a_wildcard_does_not_reach_a_critical_repo_but_an_exact_entry_does():
    both = {"read": {"standing": {"allow": ["octo/*"]}, "adhoc": {"allow": ["octo/*"]}}}
    p = policy_set(both, **{"octo/openspec": {"tier": "critical"}})
    assert p.decide("octo/app", "standing").allowed and not p.decide("octo/openspec", "standing").allowed
    assert not p.decide("octo/openspec", "read").allowed and not p.adhoc_permitted("octo/openspec")
    assert policy_set({"read": {"standing": {"allow": ["octo/openspec"]}}}, **{"octo/openspec": {"tier": "critical"}}).decide("octo/openspec", "standing").allowed


def test_push_eligibility_follows_the_tier_and_denies_win():
    p = policy_set({"read": {"standing": {"deny": ["octo/secret"]}}, "deny": ["octo/nowrite"], "push": {"deny": ["octo/nopush"]}}, **{
        n: {"tier": t} for n, t in {"octo/x": "standard", "octo/nopush": "standard", "octo/nowrite": "standard", "octo/secret": "standard",
                                    "octo/crit": "critical", "octo/pol": "policy", "octo/g": "gate"}.items()})
    assert all(p.push_eligible(r).allowed for r in ("octo/x", "octo/crit", "octo/pol", "OCTO/X"))
    for repo, word in (("octo/nopush", "denied"), ("octo/nowrite", "denied"), ("octo/secret", "denied"), ("octo/g", "tier"), ("other/x", "tier")):
        d = p.push_eligible(repo)
        assert not d.allowed and word in d.reason
    assert [p.push_kind(r) for r in ("octo/x", "octo/crit", "octo/pol", "other/y")] == [Tier.STANDARD, Tier.CRITICAL, Tier.POLICY, Tier.STANDARD]


def test_gate_repos_are_gate_eligible_and_never_token_repos():
    p = policy_set(None, **{"octo/a": {"tier": "standard"}, "octo/spec": {"tier": "gate"}})
    assert p.gate_eligible("OCTO/spec").allowed and not p.gate_eligible("octo/a").allowed and not p.push_eligible("octo/spec").allowed


@pytest.mark.covers("gate-denied", case="refuse")
@pytest.mark.parametrize("root", [{"deny": ["octo/*"]}, {"push": {"deny": ["octo/x"]}}])
def test_a_gate_repo_matched_by_a_deny_pattern_is_refused(root):
    with pytest.raises(TreeError, match="gate-denied"):
        policy_set(root, **{"octo/x": {"tier": "gate"}})


@pytest.mark.covers("gate-denied", case="accept")
def test_a_standard_repo_under_a_deny_pattern_loads_and_is_denied_at_decision():
    p = policy_set({"deny": ["octo/*"]}, **{"octo/x": {"tier": "standard"}})
    assert not p.push_eligible("octo/x").allowed


@pytest.mark.covers("ci-merge-critical", case="refuse")
@pytest.mark.parametrize("pat", ["octo/*", "octo/x", "OCTO/X"])
def test_ci_merge_never_reaches_a_critical_repo(pat):
    with pytest.raises(TreeError, match="ci-merge-critical"):
        policy_set({"push": {"ci_merge": [pat]}}, **{"octo/x": {"tier": "critical"}})


@pytest.mark.covers("ci-merge-critical", case="accept")
def test_ci_merge_matches_patterns_and_defaults_off():
    p = policy_set({"push": {"ci_merge": ["Octo/openspec", "org/*-specs"]}}, **{"octo/x": {"tier": "standard"}})
    assert p.ci_merge("octo/OpenSpec") and p.ci_merge("org/x-specs") and not p.ci_merge("octo/other")
    assert not policy_set().ci_merge("octo/openspec")


@pytest.mark.covers("policy-once", case="refuse")
def test_there_is_one_policy_remote():
    with pytest.raises(TreeError, match="policy-once"):
        policy_set(None, **{"o/a": {"tier": "policy"}, "o/b": {"tier": "policy"}})


@pytest.mark.covers("policy-once", case="accept")
def test_one_policy_remote_loads():
    assert policy_set(None, **{"o/a": {"tier": "policy"}}).push_kind("o/a") is Tier.POLICY


def test_per_repo_overrides_beat_the_root_and_omitted_keys_inherit():
    p = policy_set({"push": {"ci_read": True, "per_repo_per_day": 5, "profile": {"ci": "require-inert"}}}, **{
        "o/a": {"tier": "standard", "ci_read": False, "per_repo_per_day": 2, "accept_ci": True}, "o/b": {"tier": "standard"}})
    assert (p.ci_read("o/a"), p.per_repo_per_day("o/a"), p.ci_accepted("o/a")) == (False, 2, True)
    assert (p.ci_read("o/b"), p.per_repo_per_day("o/b"), p.ci_accepted("o/b")) == (True, 5, False)
    assert (p.ci_read("none/x"), p.per_repo_per_day("none/x")) == (True, 5)
    assert policy_set({"push": {"profile": {"ci": "accepted"}}}).ci_accepted("o/b")


def test_notify_routes_pick_a_channel_first_match_wins():
    p = policy_set({"notify": {"routes": [{"repos": ["octo/web*"], "channel": "web"}, {"repos": ["octo/*"], "channel": "other_team"}]}})
    assert (p.notify_channel("octo/website"), p.notify_channel("Octo/api"), p.notify_channel("x/y")) == ("web", "other_team", "")


def test_a_set_loads_from_a_directory(tmp_path):
    (tmp_path / "broker.yaml").write_text("schema: 1\ngate: {defaults: {refs: [ta/**], protected: [$default], force: false, delete: false}}\n")
    (tmp_path / "repos/o").mkdir(parents=True)
    (tmp_path / "repos/o/a.yaml").write_text("schema: 1\ntier: critical\n")
    p = PolicySet.load(tmp_path)
    assert p.is_critical("O/A") and p.push_kind("o/a") is Tier.CRITICAL


DEFAULTS = {"gate": {"defaults": {"refs": ["ta/**"], "protected": ["$default", "release/**"], "paths": ["export/"], "force": False, "delete": False}}}


def test_a_repo_files_gate_keys_override_the_root_defaults_one_by_one():
    p = policy_set(DEFAULTS, **{"o/store": {"tier": "gate", "refs": ["ta/**", "main"]}, "o/free": {"tier": "gate", "paths": ["docs/"], "force": True}, "o/plain": {"tier": "gate"}})
    s, f, d = p.gate("o/store"), p.gate("O/FREE"), p.gate("o/plain")
    assert (s.refs, s.paths, s.protected, s.force, s.delete) == (("ta/**", "main"), ("export/",), ("$default", "release/**"), False, False)
    assert (f.refs, f.paths, f.force, f.delete) == (("ta/**",), ("docs/",), True, False)
    assert d == p.gate("nobody/x")                                  # defaults, for a repo with no file


@pytest.mark.covers("protected-needs-paths", case="refuse")
def test_a_literal_protected_branch_opens_only_with_paths():
    no_paths = {"gate": {"defaults": {"refs": ["ta/**"], "protected": ["main"], "force": False, "delete": False}}}
    with pytest.raises(TreeError, match="protected-needs-paths"):
        policy_set(no_paths, **{"o/a": {"tier": "gate", "refs": ["main"]}})


@pytest.mark.covers("protected-needs-paths", case="accept")
def test_a_literal_protected_branch_opens_with_paths_and_a_glob_never_needs_them():
    no_paths = {"gate": {"defaults": {"refs": ["ta/**"], "protected": ["main"], "force": False, "delete": False}}}
    policy_set(no_paths, **{"o/a": {"tier": "gate", "refs": ["main"], "paths": ["x/"]}, "o/b": {"tier": "gate"}})
