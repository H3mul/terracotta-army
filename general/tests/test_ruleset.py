import pytest

from terracotta_general import ruleset
from terracotta_general.policy import Profile

P = Profile()


def good(profile=P):
    return ruleset.build(profile)


def test_built_rulesets_are_confined():
    assert ruleset.confined(P, good()) is None


def test_no_admin_bypass_when_profile_says_so():
    p = Profile(bypass_admin=False)
    rs = good(p)
    assert all(r["bypass_actors"] == [] for r in rs)
    assert ruleset.confined(p, rs) is None
    assert ruleset.confined(P, rs) is None  # an empty bypass list is fine under a profile that allows admin


@pytest.mark.parametrize("mutate,word", [
    (lambda rs: rs.clear(), "branches"),
    (lambda rs: rs[0].update(enforcement="evaluate"), "branches"),
    (lambda rs: rs[0]["rules"].pop(), "branches"),
    (lambda rs: rs[0]["conditions"]["ref_name"].update(exclude=["refs/heads/ta/**", "refs/heads/main"]), "branches"),
    (lambda rs: rs[0]["conditions"]["ref_name"].update(include=["~DEFAULT_BRANCH"]), "branches"),
    (lambda rs: rs.pop(1), "tags"),
    (lambda rs: rs[1]["rules"].pop(), "tags"),
    (lambda rs: rs[1]["conditions"]["ref_name"].update(exclude=["refs/tags/v*"]), "tags"),
    (lambda rs: rs[0].update(bypass_actors=[{"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"}]), "branches"),
    (lambda rs: rs[1].update(bypass_actors=[{"actor_id": 7, "actor_type": "DeployKey", "bypass_mode": "always"}]), "tags"),
    (lambda rs: rs[0].update(bypass_actors=[{"actor_id": 4, "actor_type": "RepositoryRole", "bypass_mode": "always"}]), "branches"),
    (lambda rs: rs[0].pop("bypass_actors"), "branches"),  # hidden: cannot tell
])
def test_not_confined(mutate, word):
    rs = good()
    mutate(rs)
    why = ruleset.confined(P, rs)
    assert why and word in why


def test_admin_bypass_refused_when_profile_forbids_it():
    assert "bypass" in ruleset.confined(Profile(bypass_admin=False), good(P))


def test_namespace_is_part_of_the_check():
    other = Profile(namespace="agent/**")
    assert ruleset.confined(other, good(P))  # built for ta/**, so agent/** is not excluded from the lock
    assert ruleset.confined(other, good(other)) is None


WF = """
name: x
on:
  push:
    branches: [main]
jobs: {a: {runs-on: x, steps: [{run: "echo ${{ secrets.TOKEN }}"}]}}
"""


@pytest.mark.parametrize("on,exposed", [
    ("push:\n    branches: [main]", False),
    ("push:\n    branches: ['**']", True),
    ("push:\n    branches: ['*']", False),  # `*` stops at a slash: ta/x is not matched
    ("push:\n    branches-ignore: ['ta/**']", False),
    ("push:\n    branches-ignore: [main]", True),
    ("push:", True),
    ("push:\n    tags: ['v*']", False),
    ("pull_request_target:", True),
    ("pull_request:", False),
    ("[push, pull_request]", True),
    ("workflow_dispatch:", False),
])
def test_ci_lint(on, exposed):
    text = WF.replace("push:\n    branches: [main]", on)
    assert bool(ruleset.ci_findings({"w.yml": text})) is exposed


def test_ci_lint_ignores_workflows_without_secrets():
    text = "on: push\njobs: {a: {runs-on: x, steps: [{run: 'echo ${{ secrets.GITHUB_TOKEN }}'}]}}"
    assert ruleset.ci_findings({"w.yml": text}) == []
    assert ruleset.ci_findings({"w.yml": text.replace("GITHUB_TOKEN", "NPM")})


def test_ci_lint_unparseable_is_a_finding():
    assert "unparseable" in ruleset.ci_findings({"w.yml": "on: [\nsecrets.X"})[0]


def test_new_rulesets_default_to_pull_request_bypass_and_always_is_an_opt_in():
    rs = ruleset.build(Profile())
    modes = {r["target"]: {a["bypass_mode"] for a in r["bypass_actors"]} for r in rs}
    assert modes == {"branch": {"pull_request"}, "tag": {"always"}}  # OQ1; GitHub's 422: a tag ruleset cannot have pull-request mode
    always = ruleset.build(Profile(bypass_mode="always"))
    assert {a["bypass_mode"] for r in always for a in r["bypass_actors"]} == {"always"}
    for kind in ("critical", "policy"):  # the tag ruleset's `always` does not break the pull-request-only rule for branches
        assert ruleset.confined(Profile(), rs, kind=kind) in (None, "the policy remote must require the `agent-paths` status check on its default branch")
    assert ruleset.confined(Profile(), rs) is None and ruleset.confined(Profile(), always) is None
