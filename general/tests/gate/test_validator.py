import fnmatch

import pytest

from terracotta_general.gate.validator import RULES, RefUpdate, check

A, B, Z = "a" * 40, "b" * 40, "0" * 40


def R(ref, rule):
    return pytest.param(ref, rule, marks=pytest.mark.covers(rule, case="refuse"))


def u(ref, old=A, new=B):
    return RefUpdate(old, new, ref)


@pytest.mark.covers(*RULES, case="accept")
@pytest.mark.parametrize("update", [
    u("refs/heads/ta/x", Z, B),                          # create
    u("refs/heads/ta/x"),                                # update (force-push is the same command)
    u("refs/heads/ta/x", A, Z),                          # delete
    u("refs/heads/ta/store/change-1"),                   # nested
    u("refs/heads/ta/a.b_c-d+e=f,g@h"),
    RefUpdate("a" * 64, "b" * 64, "refs/heads/ta/sha256"),
])
def test_accepts_inside_namespace(update):
    assert check([update]).ok


@pytest.mark.parametrize("ref,rule", [
    R("refs/heads/main", "ns-only"),
    R("refs/heads/master", "ns-only"),
    R("refs/heads/ta", "ns-only"),                        # no slash: not inside ta/**
    R("refs/heads/tax/y", "ns-only"),
    R("refs/heads/TA/x", "ns-only"),
    R("refs/heads/other/ta/x", "ns-only"),
    R("refs/heads/ta/../main", "no-dotdot"),
    R("refs/heads/ta/..", "no-dotdot"),
    R("refs/heads/ta//x", "ref-format"),
    R("refs/heads/ta/", "ref-format"),
    R("refs/heads/ta/.hidden", "ref-format"),
    R("refs/heads/ta/x.lock", "ref-format"),
    R("refs/heads/ta/x.", "ref-format"),
    R("refs/heads/ta/x@{1}", "ref-charset"),              # `{` is outside the whitelist
    R("refs/heads/ta/@{", "ref-charset"),
    R("refs/heads/ta/x y", "ref-charset"),
    R("refs/heads/ta/x\n", "ref-charset"),
    R("refs/heads/ta/x\x00y", "ref-charset"),
    R("refs/heads/ta/é", "ref-charset"),
    R("refs/heads/ta/x~1", "ref-charset"),
    R("refs/heads/ta/x:y", "ref-charset"),
    R("", "ref-charset"),
    R("refs/tags/v1", "no-tags"),
    R("refs/tags/ta/x", "no-tags"),
    R("refs/notes/commits", "no-oddball-refs"),
    R("refs/pull/1/head", "no-oddball-refs"),
    R("refs/remotes/origin/main", "no-oddball-refs"),
    R("refs/stash", "no-oddball-refs"),
    R("HEAD", "no-oddball-refs"),
    R("ta/x", "no-oddball-refs"),                         # not fully qualified
    R("refs/heads", "no-oddball-refs"),
    R("refs/changes/ta/x", "no-oddball-refs"),
])
def test_refuses_outside_namespace(ref, rule):
    v = check([u(ref)])
    assert (v.ok, v.rule) == (False, rule), v
    assert v.reason.startswith(RULES[rule])


@pytest.mark.covers("bad-sha", case="refuse")
@pytest.mark.parametrize("old,new", [("", B), (A, "xyz"), (A[:-1], B), (A.upper(), B), (A, B + "0"), (A + "0" * 24, B)])
def test_refuses_malformed_object_ids(old, new):
    assert check([RefUpdate(old, new, "refs/heads/ta/x")]).rule == "bad-sha"


@pytest.mark.covers("no-commands", case="refuse")
def test_refuses_empty_push():
    assert check([]).rule == "no-commands"


def test_all_or_nothing():
    v = check([u("refs/heads/ta/x"), u("refs/heads/main"), u("refs/heads/ta/y")])
    assert (v.ok, v.rule) == (False, "ns-only")


@pytest.mark.covers("duplicate-ref", case="refuse")
def test_refuses_duplicate_ref():
    assert check([u("refs/heads/ta/x"), u("refs/heads/ta/x", B, A)]).rule == "duplicate-ref"


def test_custom_namespace_and_bad_namespace():
    assert check([u("refs/heads/bot/x")], namespace="bot/**").ok
    assert check([u("refs/heads/ta/x")], namespace="bot/**").rule == "ns-only"
    for bad in ("**", "*", "ta/*", "ta"):
        with pytest.raises(ValueError):
            check([u("refs/heads/ta/x")], namespace=bad)


# Parity (G1): whatever the gate accepts, the ruleset profile would also leave unlocked. GitHub's
# `ta/**` exclude is a prefix match on `refs/heads/ta/`; fnmatch's `*` also crosses `/`, like `**`.
CANDIDATES = ["refs/heads/ta/x", "refs/heads/ta/a/b", "refs/heads/main", "refs/heads/ta", "refs/tags/ta/x",
              "refs/heads/ta/../main", "refs/notes/x", "refs/heads/tax/y", "refs/heads/ta//x"]


@pytest.mark.parametrize("ref", CANDIDATES)
def test_gate_never_accepts_what_the_ruleset_locks(ref):
    unlocked = fnmatch.fnmatchcase(ref, "refs/heads/ta/*")
    if check([u(ref)]).ok:
        assert unlocked
