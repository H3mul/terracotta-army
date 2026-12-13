"""ta-policy-tree 2.1, 2.7, 6.3, 10.1, 10.9: the models accept every key they define, describe every field, and refuse bad grammar."""

from __future__ import annotations

import pytest
from pydantic import BaseModel, ValidationError

from terracotta_general.policy_tree import models as m
from terracotta_general.policy_tree.models import (
    KINDS,
    GitBroker,
    GitRepo,
    WorkspaceTool,
    key_paths,
    overlay,
    vocabulary,
)
from terracotta_general.policy_tree.types import matches_path, matches_ref

META = {"name": "n", "labels": ["l"], "annotations": {"onboard.ta/verified-at": "2026-12-08"}}
PUSH = {"enabled": True, "ci_read": True, "allowed_refs": ["ta/**", "main"], "denied_refs": ["$default"], "paths": ["export/", "a.txt"], "allow_force": False, "allow_delete": False,
        "limits": {"per_repo_per_day": 1, "per_day": 2, "max_concurrent": 1}}
BROKER_FULL = {
    "schema": 1, "kind": "GitBroker", "metadata": META,
    "grants": {"read": {"enabled": True, "ttl": "30m"}, "push": PUSH},
    "notify": {"channel": "c", "events": ["pr_open", "pr_merged", "pr_stalled"], "hold_minutes": 10},
}
REPO_FULL = {
    "schema": 1, "kind": "GitRepo", "metadata": META, "repo": "github.com/o/r", "project": "p",
    "grants": {"read": {"enabled": False, "ttl": "5m"},
               "push": {"enabled": True, "ci_read": False, "allowed_refs": ["ta/**"], "denied_refs": [], "paths": ["x/"], "allow_force": True, "allow_delete": True,
                        "limits": {"per_repo_per_day": 3}}},
    "notify": {"channel": "c", "events": [], "hold_minutes": 0},
}
TOOL_FULL = {"schema": 1, "kind": "WorkspaceTool", "metadata": META,
             "pin": {"backend": "github", "tool": "koalaman/shellcheck", "version": "0.10.0", "sha256": {"linux-x64": "a" * 64}}}
MODELS = {"GitBroker": (GitBroker, BROKER_FULL), "GitRepo": (GitRepo, REPO_FULL), "WorkspaceTool": (WorkspaceTool, TOOL_FULL)}


def flatten(d: dict, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for k, v in d.items():
        out.add(prefix + k)
        if isinstance(v, dict) and k not in ("annotations", "sha256"):  # annotation and platform keys are data, not schema
            out |= flatten(v, prefix + k + ".")
    return out


@pytest.mark.parametrize("kind", MODELS)
def test_a_document_accepts_every_key_it_defines(kind):
    model, full = MODELS[kind]
    model.model_validate(full)
    assert flatten(full) == set(key_paths(model)), "add the new key to the full document, with a test"


@pytest.mark.covers(*[f"{k.lower()}.{p}" for k, (mod, _) in MODELS.items() for p in key_paths(mod)])
def test_every_key_is_covered():
    """The coverage lint (G13) reads this marker: a key is covered when a full document carries it (the test above)."""


def _all_models() -> list[type[BaseModel]]:
    seen: list[type[BaseModel]] = []

    def walk(model: type[BaseModel]) -> None:
        if model in seen:
            return
        seen.append(model)
        for f in model.model_fields.values():
            for sub in m._models_in(f.annotation):
                walk(sub)

    for k in KINDS.values():
        walk(k.model)
    walk(m.Selector)
    return seen


def test_every_model_and_field_describes_its_behaviour():
    """T10: no field without a description; a required field says Required, a defaulted scalar says its default or inheritance."""
    bad = []
    for model in _all_models():
        if not (model.__doc__ or "").strip() and not any((b.__doc__ or "").strip() for b in model.__mro__[1:-2]):
            bad.append(f"{model.__name__}: no docstring")
        for name, f in model.model_fields.items():
            d = (f.description or "").strip()
            where = f"{model.__name__}.{name}"
            if len(d) < 20:
                bad.append(f"{where}: description missing or too short")
            elif f.is_required() and "Required" not in d:
                bad.append(f"{where}: a required field's description must say Required")
            elif not f.is_required() and not m._models_in(f.annotation) and not any(w in d for w in ("Default", "inherit")):
                bad.append(f"{where}: a defaulted field's description must state the default")
    assert not bad, "\n" + "\n".join(bad)


def push(**kw):
    return m.PushOverride(**kw)


@pytest.mark.parametrize("ref", ["main", "release/1.0", "ta/**", "feat/x-y", "a.b", "$default"])
def test_valid_refs(ref):
    push(allowed_refs=[ref], denied_refs=[ref])


@pytest.mark.parametrize("ref", ["*", "**", "*/**", "feat-*", "refs/heads/main", "refs/tags/v1", "ta/*", "/ta/**", "ta/../x", ".hidden", "a.lock", "", " main", "a//b", "x/**/y"])
@pytest.mark.covers("ref-grammar", case="refuse")
def test_invalid_refs(ref):
    with pytest.raises(ValidationError, match="ref-grammar"):
        push(allowed_refs=[ref])
    with pytest.raises(ValidationError, match="ref-grammar"):
        push(denied_refs=[ref])


@pytest.mark.covers("ref-grammar", case="accept")
def test_default_token_is_valid_in_both_lists():
    push(allowed_refs=["$default"], denied_refs=["$default", "release/**"])


@pytest.mark.parametrize("path", ["export/", "export/a.json", "a.txt", "d/e/"])
@pytest.mark.covers("path-grammar", case="accept")
def test_valid_paths(path):
    push(paths=[path])


@pytest.mark.parametrize("path", ["", "/x", "../x", "a/../b", "./x", "a//b", ".git/config", "x/.gitmodules", ".github/", "a*", "a?b", "a\\b", "a\nb"])
@pytest.mark.covers("path-grammar", case="refuse")
def test_invalid_paths(path):
    with pytest.raises(ValidationError, match="path-grammar"):
        push(paths=[path])


@pytest.mark.covers("paths-empty", case="refuse")
def test_empty_paths_refused():
    with pytest.raises(ValidationError, match="paths-empty"):
        push(paths=[])


@pytest.mark.covers("ttl", case="refuse")
@pytest.mark.parametrize("ttl", ["soon", "0s", "1d", "5", ""])
def test_ttl_must_be_a_duration(ttl):
    with pytest.raises(ValidationError, match="ttl"):
        m.ReadOverride(ttl=ttl)
    with pytest.raises(ValidationError, match="ttl"):
        GitBroker.model_validate({**BROKER_FULL, "grants": {**BROKER_FULL["grants"], "read": {"enabled": True, "ttl": ttl}}})


@pytest.mark.covers("root-only", case="refuse")
@pytest.mark.parametrize("key", ["per_day", "max_concurrent"])
def test_per_day_and_max_concurrent_are_root_only(key):
    with pytest.raises(ValidationError, match="root-only"):
        GitRepo.model_validate({**REPO_FULL, "grants": {"push": {"limits": {key: 1}}}})


def test_the_broker_requires_every_grants_key_but_paths():
    for drop in ("read", "push"):
        with pytest.raises(ValidationError, match=drop):
            GitBroker.model_validate({**BROKER_FULL, "grants": {k: v for k, v in BROKER_FULL["grants"].items() if k != drop}})
    for key in (k for k in PUSH if k != "paths"):
        with pytest.raises(ValidationError, match=key):
            GitBroker.model_validate({**BROKER_FULL, "grants": {**BROKER_FULL["grants"], "push": {k: v for k, v in PUSH.items() if k != key}}})
    with pytest.raises(ValidationError, match="notify"):
        GitBroker.model_validate({k: v for k, v in BROKER_FULL.items() if k != "notify"})
    GitBroker.model_validate({**BROKER_FULL, "grants": {**BROKER_FULL["grants"], "push": {k: v for k, v in PUSH.items() if k != "paths"}}})


def test_a_bare_repo_document_is_valid_and_unknown_keys_and_kinds_are_refused():
    r = GitRepo.model_validate({"schema": 1, "kind": "GitRepo", "metadata": {"name": "n"}, "repo": "github.com/o/r"})
    assert r.grants is None and r.notify is None and r.key == "o/r"
    with pytest.raises(ValidationError):
        GitRepo.model_validate({**REPO_FULL, "kind": "Nope"})
    with pytest.raises(ValidationError, match="Extra"):
        GitRepo.model_validate({**REPO_FULL, "tier": "gate"})  # tier is gone
    with pytest.raises(ValidationError, match="Extra"):
        GitRepo.model_validate({**REPO_FULL, "spec": {}})  # no `spec:` wrapper
    with pytest.raises(ValidationError, match="schema-version"):
        GitRepo.model_validate({**REPO_FULL, "schema": 2})


@pytest.mark.covers("list-unique", case="refuse")
def test_sets_are_unique_and_the_event_enum_is_closed():
    for on in (["pr_open", "pr_open"], ["ci_merge"]):
        with pytest.raises(ValidationError):
            m.Notify(events=on)
    with pytest.raises(ValidationError, match="list-unique"):
        m.Notify(events=["pr_open", "pr_open"])
    with pytest.raises(ValidationError, match="list-unique"):
        m.Metadata(name="n", labels=["a", "a"])
    assert m.Notify(events=[]).events == []


@pytest.mark.covers("label-grammar", case="refuse")
def test_labels_are_plain():
    with pytest.raises(ValidationError, match="label-grammar"):
        m.Metadata(name="n", labels=["Has Space"])


@pytest.mark.covers("annotation-limits", "annotation-secret", case="refuse")
def test_annotations_are_strings_capped_and_never_secrets():
    ok = {"name": "n", "annotations": {"owner": "team", "onboard.ta/verified-at": "x"}}
    m.Metadata.model_validate(ok)
    for bad in ({"Bad Key": "v"}, {"k" * 64: "v"}, {"k": "v" * 1025}, {"k": 1}, {f"k{i}": "v" * 1000 for i in range(9)}):
        with pytest.raises(ValidationError):
            m.Metadata.model_validate({"name": "n", "annotations": bad})
    with pytest.raises(ValidationError, match="annotation-limits"):
        m.Metadata.model_validate({"name": "n", "annotations": {"k": "v" * 1025}})
    with pytest.raises(ValidationError, match="annotation-secret"):
        m.Metadata.model_validate({"name": "n", "annotations": {"token": "ghp_" + "a" * 36}})


def test_overlay_is_key_by_key_with_lists_and_scalars_replaced():
    base = GitBroker.model_validate(BROKER_FULL).grants
    out = overlay(base, m.GrantsOverride.model_validate({"push": {"allowed_refs": ["x/**"], "limits": {"per_repo_per_day": 9}}, "read": {"ttl": "1h"}}))
    assert out.push.allowed_refs == ["x/**"] and out.push.limits.per_repo_per_day == 9 and out.push.limits.per_day == 2
    assert out.push.denied_refs == ["$default"] and out.read.ttl == "1h" and out.read.enabled is True
    assert overlay(base, None) is base
    assert overlay(base, m.GrantsOverride.model_validate({"push": {"denied_refs": []}})).push.denied_refs == []  # `[]` replaces, it does not inherit


def test_matching():
    assert matches_ref("ta/**", "ta/x") and matches_ref("ta/**", "ta/x/y")
    assert not matches_ref("ta/**", "ta") and not matches_ref("ta/**", "tab/x") and not matches_ref("ta/**", "main")
    assert matches_ref("main", "main") and not matches_ref("main", "Main")
    assert matches_path("export/", "export/a") and not matches_path("export/", "export") and not matches_path("export/", "exports/a")
    assert matches_path("a.txt", "a.txt") and not matches_path("a.txt", "a.txt2")


def test_vocabulary_is_derived():
    v = vocabulary()
    assert "gitbroker.grants.push.allowed_refs" in v["key"] and "gitrepo.grants.push.denied_refs" in v["key"] and "gitrepo.metadata.annotations" in v["key"]
    assert "ref-grammar" in v["rule"] and "default-needs-paths" in v["rule"]


@pytest.mark.parametrize("on", [["pr_open", "pr_open"], ["pr_bogus"]])
def test_notify_on_refuses_duplicates_and_unknown_events(on):
    with pytest.raises(ValidationError, match="notify"):
        GitBroker.model_validate({**BROKER_FULL, "notify": {"events": on}})
    with pytest.raises(ValidationError, match="notify"):
        GitRepo.model_validate({"schema": 1, "kind": "GitRepo", "metadata": {"name": "r"}, "repo": "github.com/o/r", "notify": {"events": on}})
