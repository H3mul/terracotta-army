import pytest

from terracotta_general.gate.validator import RULES, Gate, RefUpdate
from terracotta_general.gate.validator import check as _check

A, B, Z = "a" * 40, "b" * 40, "0" * 40


def R(ref, rule):
    return pytest.param(ref, rule, marks=pytest.mark.covers(rule, case="refuse"))


def check(updates, gate=None, default="main"):
    return _check(updates, gate or Gate(), default)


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


STORE = Gate(allowed_refs=("main", "ta/**"), denied_refs=("release/**",), allow_force=False, allow_delete=False, paths=("export/",))


@pytest.mark.parametrize("update,rule", [
    pytest.param(u("refs/heads/main", Z, B), "ff-only-default", marks=pytest.mark.covers("ff-only-default", case="refuse")),      # the gate never creates the default branch
    pytest.param(u("refs/heads/release/1.0"), "denied-ref", marks=pytest.mark.covers("denied-ref", case="refuse")),
    pytest.param(u("refs/heads/main", A, Z), "no-delete-default", marks=pytest.mark.covers("no-delete-default", case="refuse")),
    pytest.param(u("refs/heads/ta/x", A, Z), "no-delete", marks=pytest.mark.covers("no-delete", case="refuse")),
    pytest.param(u("refs/heads/other"), "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
])
def test_gate_policy_refusals(update, rule):
    assert check([update], STORE, "main").rule == rule


@pytest.mark.parametrize("update,entry", [(u("refs/heads/main"), "main"), (u("refs/heads/ta/x", Z, B), "ta/**"), (u("refs/heads/ta/x", A, B), "ta/**")])
def test_gate_policy_accepts_and_names_the_entry(update, entry):
    v = check([update], STORE, "main")
    assert v.ok and v.entries == ((update.ref, entry),)


@pytest.mark.covers("default-needs-paths", case="refuse")
def test_the_default_branch_opens_only_with_paths_and_never_by_a_glob():
    assert check([u("refs/heads/main")], Gate(allowed_refs=("main",), paths=None), "main").rule == "default-needs-paths"
    assert check([u("refs/heads/main")], Gate(allowed_refs=("$default",), paths=None), "main").rule == "default-needs-paths"
    assert check([u("refs/heads/main")], Gate(allowed_refs=("$default",), paths=("a/",)), "main").ok
    assert check([u("refs/heads/ma/x")], Gate(allowed_refs=("ma/**",)), "ma/x").rule == "ref-allowed"      # a prefix entry never opens the default branch
    assert check([u("refs/heads/trunk")], Gate(allowed_refs=("trunk",), paths=("a/",)), "trunk").ok


@pytest.mark.covers("denied-ref", case="accept")
def test_denied_refs_take_precedence_and_accept_the_token():
    g = Gate(allowed_refs=("ta/**", "main"), denied_refs=("$default",), paths=("a/",))
    assert check([u("refs/heads/main")], g, "main").rule == "denied-ref"
    assert check([u("refs/heads/main")], g, "trunk").ok                                  # main is not the default there: an ordinary allowed branch
    assert check([u("refs/heads/ta/x")], g, None).rule == "ref-allowed"                  # the default branch unknown: nothing passes (fail closed)
