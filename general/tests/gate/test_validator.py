import fnmatch

import pytest

from terracotta_general.gate.validator import RULES, Gate, RefUpdate, check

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
    R("refs/heads/main", "ref-allowed"),
    R("refs/heads/master", "ref-allowed"),
    R("refs/heads/ta", "ref-allowed"),                        # no slash: not inside ta/**
    R("refs/heads/tax/y", "ref-allowed"),
    R("refs/heads/TA/x", "ref-allowed"),
    R("refs/heads/other/ta/x", "ref-allowed"),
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
    assert (v.ok, v.rule) == (False, "ref-allowed")


@pytest.mark.covers("duplicate-ref", case="refuse")
def test_refuses_duplicate_ref():
    assert check([u("refs/heads/ta/x"), u("refs/heads/ta/x", B, A)]).rule == "duplicate-ref"


def test_custom_namespace_and_bad_namespace():
    assert check([u("refs/heads/bot/x")], gate=Gate.namespace("bot/**")).ok
    assert check([u("refs/heads/ta/x")], gate=Gate.namespace("bot/**")).rule == "ref-allowed"
    for bad in ("**", "*", "ta/*", "ta"):
        with pytest.raises(ValueError):
            Gate.namespace(bad)


# Parity (G1): whatever the gate accepts, the ruleset profile would also leave unlocked. GitHub's
# `ta/**` exclude is a prefix match on `refs/heads/ta/`; fnmatch's `*` also crosses `/`, like `**`.
CANDIDATES = ["refs/heads/ta/x", "refs/heads/ta/a/b", "refs/heads/main", "refs/heads/ta", "refs/tags/ta/x",
              "refs/heads/ta/../main", "refs/notes/x", "refs/heads/tax/y", "refs/heads/ta//x"]


@pytest.mark.parametrize("ref", CANDIDATES)
def test_gate_never_accepts_what_the_ruleset_locks(ref):
    unlocked = fnmatch.fnmatchcase(ref, "refs/heads/ta/*")
    if check([u(ref)]).ok:
        assert unlocked


STORE = Gate(refs=("main", "ta/**"), protected=("$default", "release/**"), force=False, delete=False, paths=("export/",))


@pytest.mark.parametrize("update,rule", [
    pytest.param(u("refs/heads/main", Z, B), "protected-ref", marks=pytest.mark.covers("protected-ref", case="refuse")),            # creating a protected ref
    pytest.param(u("refs/heads/release/1.0"), "protected-ref", marks=pytest.mark.covers("protected-ref", case="refuse")),          # a glob never opens one
    pytest.param(u("refs/heads/main", A, Z), "no-delete-protected", marks=pytest.mark.covers("no-delete-protected", case="refuse")),
    pytest.param(u("refs/heads/ta/x", A, Z), "no-delete", marks=pytest.mark.covers("no-delete", case="refuse")),
    pytest.param(u("refs/heads/other"), "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
])
def test_gate_policy_refusals(update, rule):
    assert check([update], STORE, "main").rule == rule


@pytest.mark.parametrize("update,entry", [(u("refs/heads/main"), "main"), (u("refs/heads/ta/x", Z, B), "ta/**"), (u("refs/heads/ta/x", A, B), "ta/**")])
def test_gate_policy_accepts_and_names_the_entry(update, entry):
    v = check([update], STORE, "main")
    assert v.ok and v.entries == ((update.ref, entry),)


def test_a_protected_ref_needs_paths_and_an_exact_entry():
    no_paths = Gate(refs=("main",), protected=("$default",), paths=None)
    assert check([u("refs/heads/main")], no_paths, "main").rule == "protected-ref"
    assert check([u("refs/heads/main")], Gate(refs=("m**/**",), protected=("main",), paths=("a/",)), "main").rule == "protected-ref"
    assert check([u("refs/heads/trunk")], Gate(refs=("trunk",), protected=("$default",), paths=("a/",)), "trunk").ok


def test_the_default_branch_follows_the_live_one_and_unknown_fails_closed():
    g = Gate(refs=("main", "dev"), protected=("$default",), paths=("a/",))
    assert check([u("refs/heads/dev")], g, "main").ok                           # dev is not the default here
    assert check([u("refs/heads/dev")], g, "dev").ok and check([u("refs/heads/dev", Z, B)], g, "dev").rule == "protected-ref"
    assert check([u("refs/heads/dev")], g, None).rule == "protected-ref"        # unknown while `$default` is protected: nothing passes
    assert check([u("refs/heads/dev")], Gate(refs=("dev",), paths=("a/",)), None).ok
