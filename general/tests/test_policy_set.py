"""ta-policy-tree 2.3, 10.2: membership decides, and every member's grants are the GitBroker's with its own laid over them."""

from __future__ import annotations

import pytest
from factory import policy_set, write_tree

from terracotta_general.policy import Code
from terracotta_general.policy_tree.loader import TreeError
from terracotta_general.policy_tree.policyset import PolicySet

NO_READ = {"grants": {"read": {"enabled": False}}}
NO_PUSH = {"grants": {"push": {"enabled": False}}}


def test_a_repo_with_no_document_is_denied_everything():
    p = policy_set(None, **{"octo/a": {}})
    for repo in ("octo/b", "NOBODY/x"):
        for d in (p.decide_read(repo), p.gate_eligible(repo)):
            assert not d.allowed and d.code is Code.NOT_LISTED
    assert not policy_set().decide_read("a/b").allowed  # an empty set has no members


def test_a_bare_document_inherits_every_default_and_matching_is_case_insensitive():
    p = policy_set({"grants": {"read": {"ttl": "20m"}}}, **{"octo/a": {}})
    d = p.decide_read("OCTO/a")
    assert d.allowed and d.ttl == 20 * 60 and d.code is Code.ALLOWED
    assert p.gate_eligible("octo/A").allowed
    g = p.gate("octo/a")
    assert (g.allowed_refs, g.denied_refs, g.allow_force, g.allow_delete, g.paths) == (("ta/**",), ("$default",), False, False, None)


def test_a_documents_keys_override_the_broker_one_by_one_and_lists_replace():
    p = policy_set(None, **{
        "o/store": {"grants": {"push": {"allowed_refs": ["main"], "denied_refs": [], "paths": ["contributions/"]}}},
        "o/free": {"grants": {"push": {"allow_force": True, "paths": ["docs/"]}}, "notify": {"channel": "x"}},
        "o/quiet": {"grants": {"read": {"ttl": "5m"}}}})
    s, f = p.gate("o/store"), p.gate("O/FREE")
    assert (s.allowed_refs, s.denied_refs, s.paths, s.allow_force) == (("main",), (), ("contributions/",), False)  # the lists were replaced, the rest inherited
    assert (f.allowed_refs, f.denied_refs, f.paths, f.allow_force) == (("ta/**",), ("$default",), ("docs/",), True)
    assert p.decide_read("o/quiet").ttl == 300 and p.decide_read("o/free").ttl == 30 * 60
    assert p.gate("nobody/x") == p.gate("o/plain")  # the GitBroker's defaults for a repo with no document


def test_read_and_push_switch_independently():
    p = policy_set(None, **{"o/ro": NO_PUSH, "o/wo": NO_READ})
    assert p.decide_read("o/ro").allowed and not p.gate_eligible("o/ro").allowed and p.gate_eligible("o/ro").code is Code.DENIED
    assert not p.decide_read("o/wo").allowed and p.decide_read("o/wo").code is Code.DENIED and p.gate_eligible("o/wo").allowed


def test_the_broker_can_turn_a_grant_off_for_everyone_and_a_member_can_turn_it_on():
    p = policy_set({"grants": {"push": {"enabled": False}}}, **{"o/a": {}, "o/b": {"grants": {"push": {"enabled": True}}}})
    assert not p.gate_eligible("o/a").allowed and p.gate_eligible("o/b").allowed


def test_ci_read_limits_and_the_pusher_permissions_follow_the_overrides():
    p = policy_set({"grants": {"push": {"ci_read": True, "limits": {"per_repo_per_day": 5, "per_day": 9, "max_concurrent": 3}}}},
                   **{"o/a": {"grants": {"push": {"ci_read": False, "limits": {"per_repo_per_day": 2}}}}, "o/b": {}})
    assert (p.ci_read("o/a"), p.per_repo_per_day("o/a"), p.ci_read("o/b"), p.per_repo_per_day("o/b")) == (False, 2, True, 5)
    assert (p.per_day, p.max_concurrent, p.ci_read_any()) == (9, 3, True)
    assert not policy_set(None, **{"o/a": {}}).ci_read_any()
    assert policy_set(None, **{"o/a": {"grants": {"push": {"ci_read": True}}}}).ci_read_any()


def test_notify_resolves_on_and_channel_key_by_key_and_a_list_replaces():
    p = policy_set(None, **{"o/a": {}, "o/b": {"notify": {"events": ["pr_merged"]}}, "o/c": {"notify": {"events": [], "channel": "web"}}, "o/d": {"notify": {"channel": "web"}}})
    assert [e.value for e in p.notify("o/a").events] == ["pr_open", "pr_stalled"] and p.notify_channel("o/a") == ""
    assert [e.value for e in p.notify("o/b").events] == ["pr_merged"]
    assert p.notify("o/c").events == [] and p.notify_channel("O/C") == "web"  # `[]` is silence, not "inherit"
    assert [e.value for e in p.notify("o/d").events] == ["pr_open", "pr_stalled"] and p.notify_channel("o/d") == "web"
    assert [e.value for e in p.notify("none/x").events] == ["pr_open", "pr_stalled"]


@pytest.mark.covers("default-needs-paths", case="refuse")
@pytest.mark.parametrize("push", [{"allowed_refs": ["main"], "denied_refs": []}, {"allowed_refs": ["ta/**", "trunk"]}])
def test_an_exact_allowed_ref_needs_paths(push):
    with pytest.raises(TreeError, match="default-needs-paths"):
        policy_set(None, **{"o/a": {"grants": {"push": push}}})


@pytest.mark.covers("default-needs-paths", case="accept")
def test_an_exact_ref_opens_with_paths_and_the_rest_never_needs_them():
    policy_set(None, **{"o/a": {"grants": {"push": {"allowed_refs": ["main"], "denied_refs": [], "paths": ["x/"]}}},
                        "o/b": {"grants": {"push": {"allowed_refs": ["ta/**", "$default"], "denied_refs": ["$default"]}}},  # `$default` is decided per push
                        "o/c": {"grants": {"push": {"allowed_refs": ["main"], "denied_refs": ["main"]}}}})  # an exact entry that is also denied is inert


def test_the_broker_default_is_checked_too():
    with pytest.raises(TreeError, match="default-needs-paths"):
        policy_set({"grants": {"push": {"allowed_refs": ["ta/**", "main"], "denied_refs": []}}}, **{"o/a": {}})


def test_a_set_loads_from_a_directory(tmp_path):
    write_tree(tmp_path, None, **{"o/a": {"grants": {"read": {"ttl": "1h"}}}})
    p = PolicySet.load(tmp_path)
    assert p.decide_read("O/A").ttl == 3600 and p.model_dump_json() == PolicySet.load(tmp_path).model_dump_json()


def test_deny_all_has_no_members_and_every_default_off():
    p = PolicySet.deny_all()
    assert not p.decide_read("a/b").allowed and not p.gate_eligible("a/b").allowed and p.repos == {}
