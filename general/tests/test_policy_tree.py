"""ta-policy-tree 2.1, 2.7, 6.3: the models accept every key they define, describe every field, and refuse bad grammar."""

from __future__ import annotations

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from terracotta_general.policy_tree import models as m
from terracotta_general.policy_tree.models import RepoFile, Root, key_paths, vocabulary
from terracotta_general.policy_tree.types import matches_path, matches_ref

ROOT_FULL = {
    "schema": 1,
    "github_apps": {"reader": {"client_id": "a", "slug": "b"}, "pusher": {"client_id": "c", "slug": "d"}},
    "read": {"standing": {"allow": ["o/*"], "deny": ["o/x"]}, "adhoc": {"allow": ["o/*"], "max_ttl": "1h"}, "implied": True},
    "deny": ["o/secret"],
    "push": {"deny": ["o/no"], "ci_merge": ["o/m"],
             "profile": {"namespace": "ta/**", "bypass_admin": True, "bypass_mode": "pull_request", "ci": "require-inert"},
             "per_repo_per_day": 1, "per_day": 2, "max_concurrent": 1, "ci_read": True},
    "gate": {"defaults": {"refs": ["ta/**"], "protected": ["$default", "release/**"], "paths": ["export/"], "force": True, "delete": True}},
    "limits": {"grants_per_day": 1, "mints_per_day": 1},
    "notify": {"routes": [{"repos": ["o/*"], "channel": "c"}]},
}
BASE = {"schema": 1, "repo": "o/r", "project": "p", "labels": ["l"], "standing": True}
REPO_FULL = {
    "gate": {**BASE, "tier": "gate", "refs": ["ta/**", "main"], "paths": ["export/", "a.txt"], "protected": ["$default"], "force": False, "delete": False},
    "standard": {**BASE, "tier": "standard", "ci_read": True, "per_repo_per_day": 3, "accept_ci": True},
    "critical": {**BASE, "tier": "critical", "ci_read": False, "per_repo_per_day": 3, "static_workflows": ["lint.yml"],
                 "hardening": {"visibility": "public", "checks": ["c"], "min_approvals": 0, "actions": "selected", "allowed_actions": ["a/b@*"], "pin_actions": True,
                               "interaction": "collaborators_only", "collaborators": ["x"], "owners": ["y"], "admin": "z", "environments": ["release"],
                               "admin_bypass": False, "protect_tags": True}},
    "policy": {**BASE, "tier": "policy", "paths": ["workflows/**"]},
}
REPO = TypeAdapter(RepoFile)
MODELS = {"gate": m.GateRepo, "standard": m.StandardRepo, "critical": m.CriticalRepo, "policy": m.PolicyRepo}


def flatten(d: dict, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for k, v in d.items():
        out.add(prefix + k)
        for item in (v if isinstance(v, list) else [v]):
            if isinstance(item, dict):
                out |= flatten(item, prefix + k + ".")
    return out


def _marks(prefix: str, model: type[BaseModel]):
    return pytest.mark.covers(*[prefix + k for k in key_paths(model)])


@_marks("root.", Root)
def test_root_accepts_every_key_it_defines():
    Root.model_validate(ROOT_FULL)
    assert flatten(ROOT_FULL) == set(key_paths(Root)), "add the new key to ROOT_FULL, with a test"


@pytest.mark.covers(*[f"repo[{t}].{k}" for t, mod in MODELS.items() for k in key_paths(mod)])
@pytest.mark.parametrize("tier", MODELS)
def test_repo_file_accepts_every_key_it_defines(tier):
    REPO.validate_python(REPO_FULL[tier])
    assert flatten(REPO_FULL[tier]) == set(key_paths(MODELS[tier])), "add the new key to REPO_FULL, with a test"


def _all_models() -> list[type[BaseModel]]:
    seen: list[type[BaseModel]] = []

    def walk(model: type[BaseModel]) -> None:
        if model in seen:
            return
        seen.append(model)
        for f in model.model_fields.values():
            for sub in m._models_in(f.annotation):
                walk(sub)

    for root in (Root, *MODELS.values()):
        walk(root)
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


@pytest.mark.parametrize("ref", ["main", "release/1.0", "ta/**", "feat/x-y", "a.b"])
def test_valid_refs(ref):
    m.GatePolicy(refs=[ref])


@pytest.mark.parametrize("ref", ["*", "**", "*/**", "feat-*", "refs/heads/main", "refs/tags/v1", "ta/*", "/ta/**", "ta/../x", ".hidden", "a.lock", "", " main", "$default", "a//b", "x/**/y"])
@pytest.mark.covers("ref-grammar", case="refuse")
def test_invalid_refs(ref):
    with pytest.raises(ValidationError, match="ref-grammar"):
        m.GatePolicy(refs=[ref])


@pytest.mark.covers("ref-grammar", case="accept")
def test_default_token_only_in_protected():
    m.GatePolicy(protected=["$default", "release/**"])


@pytest.mark.parametrize("path", ["export/", "export/a.json", "a.txt", "d/e/"])
@pytest.mark.covers("path-grammar", case="accept")
def test_valid_paths(path):
    m.GatePolicy(paths=[path])


@pytest.mark.parametrize("path", ["", "/x", "../x", "a/../b", "./x", "a//b", ".git/config", "x/.gitmodules", ".github/", "a*", "a?b", "a\\b", "a\nb"])
@pytest.mark.covers("path-grammar", case="refuse")
def test_invalid_paths(path):
    with pytest.raises(ValidationError, match="path-grammar"):
        m.GatePolicy(paths=[path])


@pytest.mark.covers("paths-empty", case="refuse")
def test_empty_paths_refused():
    with pytest.raises(ValidationError, match="paths-empty"):
        m.GatePolicy(paths=[])


@pytest.mark.covers("policy-paths-floor", case="refuse")
def test_policy_paths_floor():
    with pytest.raises(ValidationError, match="policy-paths-floor"):
        REPO.validate_python({"schema": 1, "tier": "policy", "paths": ["deploy/broker.yaml"]})


@pytest.mark.covers("namespace", case="refuse")
def test_namespace_must_be_a_prefix():
    bad = {**ROOT_FULL, "push": {"profile": {"namespace": "**"}}}
    with pytest.raises(ValidationError, match="namespace"):
        Root.model_validate(bad)


@pytest.mark.covers("ttl", case="refuse")
def test_ttl_must_be_a_duration():
    bad = {**ROOT_FULL, "read": {"adhoc": {"max_ttl": "soon"}}}
    with pytest.raises(ValidationError, match="ttl"):
        Root.model_validate(bad)


def test_missing_gate_defaults_is_refused():
    bad = {k: v for k, v in ROOT_FULL.items() if k != "gate"}
    with pytest.raises(ValidationError, match="gate"):
        Root.model_validate(bad)
    bad = {**ROOT_FULL, "gate": {"defaults": {"refs": ["ta/**"]}}}
    with pytest.raises(ValidationError, match="protected"):
        Root.model_validate(bad)


def test_one_tier_per_file_and_unknown_keys_refused():
    with pytest.raises(ValidationError):
        REPO.validate_python({"schema": 1, "tier": "nope"})
    with pytest.raises(ValidationError, match="accept_ci"):  # a critical repo cannot accept CI: no such key on its tier
        REPO.validate_python({"schema": 1, "tier": "critical", "accept_ci": True})
    with pytest.raises(ValidationError):
        REPO.validate_python({"schema": 2, "tier": "gate"})


def test_repo_echo_is_lowercase_and_exact():
    assert REPO.validate_python({"schema": 1, "tier": "gate", "repo": "o/r"}).repo == "o/r"
    for bad in ("O/R", "o/*"):
        with pytest.raises(ValidationError):
            REPO.validate_python({"schema": 1, "tier": "gate", "repo": bad})


def test_matching():
    assert matches_ref("ta/**", "ta/x") and matches_ref("ta/**", "ta/x/y")
    assert not matches_ref("ta/**", "ta") and not matches_ref("ta/**", "tab/x") and not matches_ref("ta/**", "main")
    assert matches_ref("main", "main") and not matches_ref("main", "Main")
    assert matches_path("export/", "export/a") and not matches_path("export/", "export") and not matches_path("export/", "exports/a")
    assert matches_path("a.txt", "a.txt") and not matches_path("a.txt", "a.txt2")


def test_vocabulary_is_derived():
    v = vocabulary()
    assert "root.gate.defaults.refs" in v["key"] and "repo[gate].protected" in v["key"] and "ref-grammar" in v["rule"]
