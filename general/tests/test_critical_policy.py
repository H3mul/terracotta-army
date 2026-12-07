"""Critical profile (D20, ta-branch-confined-write 15.2-15.7) and the path-restricted policy remote (D22b, 17.6)."""
import asyncio
import functools

import pytest
from test_pushes import Clock, Rig  # noqa: F401

from terracotta_general import ruleset
from terracotta_general.policy import Policy, Profile

P = Profile()
CRIT = """
critical: ["octo/crit", "octo/flux"]
write: {push: {allow: ["octo/a"], critical: ["octo/crit", "octo/flux"], policy: {repo: octo/ta-policy}}}
"""


def sync(f):
    @functools.wraps(f)
    def run(*a, **k):
        return asyncio.run(f(*a, **k))
    return run


# ---- 15.2 loader -------------------------------------------------------------------------------

def test_critical_and_policy_entries_load_and_decide():
    p = Policy.load(CRIT)
    assert p.push_eligible("octo/crit").allowed and p.push_kind("octo/crit") == "critical"
    assert p.push_eligible("OCTO/Ta-Policy").allowed and p.push_kind("octo/ta-policy") == "policy"
    assert p.push_kind("octo/a") == "standard" and not p.push_eligible("octo/other").allowed
    assert p.write.push.policy.paths == ["workflows/**", "apps/**", "capabilities/**"]


@pytest.mark.parametrize("text,word", [
    ('critical: ["octo/*"]\nwrite: {push: {critical: ["octo/*"]}}', "exact"),
    ('write: {push: {critical: ["octo/crit"]}}', "critical:"),  # not in the critical set
    ('critical: [octo/c]\nwrite: {push: {critical: [octo/c], allow: [octo/c]}}', "both"),
    ('critical: [octo/c]\nwrite: {push: {critical: [octo/c], accept_ci: [octo/c]}}', "static-only"),
    ('critical: [octo/c]\nwrite: {push: {critical: [octo/c], profile: {bypass_mode: always}}}', None),
    ('write: {push: {static_workflows: {octo/z: [a.yml]}}}', "not in write.push.critical"),
    ('write: {push: {policy: {repo: octo/p}, allow: [octo/p]}}', "policy remote"),
    ('critical: [octo/p]\nwrite: {push: {policy: {repo: octo/p}, critical: [octo/p]}}', "policy remote"),
    ('write: {push: {policy: {repo: "octo/*"}}}', "exact"),
    ('write: {push: {policy: {repo: octo/p, paths: ["deploy/broker.yaml"]}}}', "never write"),
    ('write: {push: {policy: {repo: octo/p, paths: ["**"]}}}', "never write"),
    ('write: {push: {policy: {repo: octo/p, paths: ["deploy/**"]}}}', "never write"),
    ('write: {push: {policy: {repo: octo/p, paths: [".github/workflows/x.yml"]}}}', "never write"),
    ('write: {push: {policy: {repo: octo/p, paths: ["tools/**"]}}}', "never write"),
    ('write: {push: {policy: {repo: octo/p, paths: ["../x"]}}}', "never write"),
])
def test_loader_rejections(text, word):
    if word is None:  # `always` is not even a profile word for the critical kind: the shared profile accepts it, confined() refuses it
        Policy.load(text)
        return
    with pytest.raises(ValueError, match=word):
        Policy.load(text)


def test_a_critical_repo_in_the_critical_set_but_not_listed_is_not_pushable_even_if_a_glob_allows():
    p = Policy.load('critical: [octo/crit]\nwrite: {push: {allow: [octo/a]}}')
    d = p.push_eligible("octo/crit")
    assert not d.allowed and "write.push.critical" in d.reason


def test_deny_still_wins_over_critical_and_policy():
    p = Policy.load(CRIT.replace("write: {", "write: {deny: [octo/crit, octo/ta-policy], "))
    assert not p.push_eligible("octo/crit").allowed and not p.push_eligible("octo/ta-policy").allowed


def test_policy_remote_under_url_or_case_variants_is_still_only_its_own_entry():
    p = Policy.load("write: {push: {policy: {repo: Octo/Ta-Policy}}}")
    assert p.push_eligible("octo/ta-policy").allowed and p.push_kind("OCTO/TA-POLICY") == "policy"


# ---- 15.3 / 17.6c confined() -------------------------------------------------------------------

def good():
    return ruleset.build(P)


def test_critical_needs_pull_request_mode_and_standard_is_unchanged():
    rs = good()
    assert ruleset.confined(P, rs, kind="critical") is None
    for r in rs:
        r["bypass_actors"][0]["bypass_mode"] = "always"
    assert "pull-request" in ruleset.confined(P, rs, kind="critical")
    assert ruleset.confined(P, rs) is None  # standard: any mode (repos from before OQ1)


@pytest.mark.parametrize("mutate", [
    lambda rs: rs[0].update(bypass_actors=[{"actor_id": 9, "actor_type": "Integration", "bypass_mode": "pull_request"}]),
    lambda rs: rs.pop(1),
    lambda rs: rs[0].update(enforcement="evaluate"),
    lambda rs: rs[0].pop("bypass_actors"),
])
def test_critical_not_confined_rows(mutate):
    rs = good()
    mutate(rs)
    assert ruleset.confined(P, rs, kind="critical")


def test_hidden_bypass_is_accepted_for_a_listed_critical_repo_only_with_hidden_ok():
    rs = good()
    for r in rs:
        r.pop("bypass_actors")
    assert ruleset.confined(P, rs, kind="critical")
    assert ruleset.confined(P, rs, hidden_ok=True, kind="critical") is None


def paths_rule():
    return {"name": "ta-agent-paths", "target": "branch", "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [{"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "agent-paths"}]}}]}


def test_policy_remote_needs_the_agent_paths_check_and_fails_closed():
    rs = good()
    assert "agent-paths" in ruleset.confined(P, rs, kind="policy")
    assert ruleset.confined(P, [*rs, paths_rule()], kind="policy") is None
    for mutate in (lambda r: r.update(enforcement="evaluate"), lambda r: r.update(target="tag"),
                   lambda r: r["conditions"]["ref_name"].update(include=["refs/heads/dev"]),
                   lambda r: r["rules"][0]["parameters"]["required_status_checks"].__setitem__(0, {"context": "other"})):
        bad = paths_rule()
        mutate(bad)
        assert ruleset.confined(P, [*rs, bad], kind="policy")


# ---- 15.4 static-only CI -----------------------------------------------------------------------

LINT = "on: [pull_request]\njobs: {a: {runs-on: x, steps: [{run: lint}]}}"
BUILD = "on:\n  push:\n    branches: [main]\njobs: {a: {runs-on: x, steps: [{run: build}]}}"
BUILD_ALL = "on: push\njobs: {a: {runs-on: x, steps: [{run: build}]}}"
IGN = "on:\n  push:\n    branches-ignore: ['ta/**']\njobs: {a: {runs-on: x, steps: [{run: build}]}}"


def test_static_only_lists_every_workflow_that_fires_for_the_namespace():
    files = {"lint.yml": LINT, "build.yml": BUILD, "all.yml": BUILD_ALL, "ign.yml": IGN}
    out = ruleset.static_findings(files, [])
    assert [f.split(":")[0] for f in out] == ["all.yml", "lint.yml"]  # main-only and ta-ignoring workflows are inert
    assert ruleset.static_findings(files, ["lint.yml"]) == [out[0]]
    assert ruleset.static_findings(files, ["lint.yml", "all.yml"]) == []


def test_pull_request_target_and_unparseable_count():
    assert ruleset.static_findings({"p.yml": "on: pull_request_target\njobs: {}"}, [])
    assert ruleset.static_findings({"bad.yml": "on: [unclosed"}, [])


# ---- 15.7 negative tests through the mint -------------------------------------------------------

def policy_rig(tmp_path, text):
    r = Rig(tmp_path)
    r.policy = Policy.load(text)
    return r


@sync
async def test_no_token_for_a_critical_repo_without_its_entry_even_when_allow_matches(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {allow: ["octo/crit"]}}')
    assert (await r.p.token_for("octo/crit", "sandbox"))[0] is None


@sync
async def test_critical_repo_with_entry_gets_a_token_when_confined_and_static(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {critical: [octo/crit]}}')
    tok, _ = await r.p.token_for("octo/crit", "sandbox")
    assert tok.value in r.fake.tokens


@sync
async def test_critical_repo_with_always_bypass_is_refused(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {critical: [octo/crit]}}')
    for rs in r.fake.rulesets["octo/crit"]:
        rs["bypass_actors"][0]["bypass_mode"] = "always"
    assert "pull-request" in (await r.p.assess("octo/crit"))
    assert (await r.p.token_for("octo/crit", "sandbox"))[0] is None


@sync
async def test_critical_static_only_failure_blocks_the_entry_and_static_listing_unblocks_it(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {critical: [octo/crit]}}')
    r.fake.workflows["octo/crit"] = {"build.yml": BUILD_ALL}
    assert "static_workflows" in (await r.p.assess("octo/crit"))
    r.policy = Policy.load('critical: [octo/crit]\nwrite: {push: {critical: [octo/crit], static_workflows: {octo/crit: [build.yml]}}}')
    assert await r.p.assess("octo/crit") is None


@sync
async def test_critical_ci_is_never_accepted(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {critical: [octo/crit], profile: {ci: accepted}}}')
    r.fake.workflows["octo/crit"] = {"build.yml": BUILD_ALL}
    assert await r.p.assess("octo/crit")


@sync
async def test_policy_remote_gets_a_token_only_with_the_paths_check(tmp_path):
    r = policy_rig(tmp_path, 'write: {push: {policy: {repo: octo/crit}}}')
    assert "agent-paths" in (await r.p.assess("octo/crit"))
    r.fake.rulesets["octo/crit"].append({**paths_rule(), "id": 9})
    assert await r.p.assess("octo/crit") is None


@sync
async def test_drift_on_a_critical_repo_revokes_and_blocks_mints(tmp_path):
    r = policy_rig(tmp_path, 'critical: [octo/crit]\nwrite: {push: {critical: [octo/crit]}}')
    tok, _ = await r.p.token_for("octo/crit", "sandbox")
    for rs in r.fake.rulesets["octo/crit"]:
        rs["bypass_actors"][0]["bypass_mode"] = "always"
    r.clk.t += 16 * 60
    await r.p.sweep()
    assert r.fake.tokens[tok.value]["revoked"]  # revoked by the re-check
    assert (await r.p.token_for("octo/crit", "sandbox"))[0] is None
