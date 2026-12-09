"""Repo confinement: the rulesets that keep the Pusher bot inside `ta/**`, and the check for them.

GitHub cannot limit a token to a branch, so the push tier rests on the repo refusing the write. This
module holds both halves, so they cannot drift: `build` makes the rulesets `harden` applies from the
policy profile, and `confined` reads rulesets back and says whether the bot is really kept in. Both are
pure; fetching is `fetch`. Anything missing, unreadable or unrecognised counts as not confined.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import yaml

from terracotta_general.github import GitHubError
from terracotta_general.policy import Policy, Profile, Tier
from terracotta_general.policy_tree.models import path

BRANCH_NAME, TAG_NAME = "ta-confinement", "ta-confinement-tags"
ADMIN_ROLE = 5  # GitHub's id for the repository admin role
BRANCH_RULES = {"update", "creation", "deletion", "non_fast_forward"}
TAG_RULES = {"update", "creation", "deletion"}

Request = Callable[..., Awaitable[httpx.Response]]  # (method, path, **kw) with the bearer already bound


def build(profile: Profile) -> list[dict]:
    """The two rulesets (branches, tags) for a profile: everything outside the namespace is locked."""
    bypass = ([{"actor_id": ADMIN_ROLE, "actor_type": "RepositoryRole", "bypass_mode": profile.bypass_mode}]
              if profile.bypass_admin else [])
    ns = f"refs/heads/{profile.namespace}"
    return [
        {"name": BRANCH_NAME, "target": "branch", "enforcement": "active", "bypass_actors": bypass,
         "conditions": {"ref_name": {"include": ["~ALL"], "exclude": [ns]}},
         "rules": [{"type": t} for t in sorted(BRANCH_RULES)]},
        # GitHub refuses pull-request mode on a tag ruleset (422: there are no PRs for tags), so tags carry `always`
        {"name": TAG_NAME, "target": "tag", "enforcement": "active",
         "bypass_actors": [{**a, "bypass_mode": "always"} for a in bypass],
         "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
         "rules": [{"type": t} for t in sorted(TAG_RULES)]},
    ]


# The admin role is accepted in either mode: repos onboarded before OQ1 carry `always`, and the sweep (ta-policy), not the mint, reports it.
# The critical and policy kinds (D20, D22b) accept it in pull-request mode only on branches: a direct push to the default branch stays refused for everyone.
# A tag ruleset cannot have pull-request mode (GitHub's 422), so its admin bypass is `always` in every kind.
def _bypass_ok(rs: dict, profile: Profile, hidden_ok: bool = False, kind: Tier = Tier.STANDARD) -> bool:
    actors = rs.get("bypass_actors")
    if not isinstance(actors, list):
        return hidden_ok  # not shown to the Pusher's token: accepted only for a repo the operator named in policy (the onboarding tool verified it)
    return all(profile.bypass_admin and a.get("actor_type") == "RepositoryRole" and a.get("actor_id") == ADMIN_ROLE
               and (kind == Tier.STANDARD or rs.get("target") == "tag" or a.get("bypass_mode") == "pull_request") for a in actors)


PATHS_CHECK = "agent-paths"


def _requires_paths_check(rulesets: list[dict]) -> bool:
    for rs in rulesets:
        inc = ((rs.get("conditions") or {}).get("ref_name") or {}).get("include") or []
        if rs.get("enforcement") != "active" or rs.get("target") != "branch" or not ({"~DEFAULT_BRANCH", "~ALL"} & set(inc)):
            continue
        for r in rs.get("rules") or []:
            if isinstance(r, dict) and r.get("type") == "required_status_checks" and any(
                    isinstance(c, dict) and c.get("context") == PATHS_CHECK
                    for c in (r.get("parameters") or {}).get("required_status_checks") or []):
                return True
    return False


def _covers(rs: dict, target: str, needed: set[str], excluded: set[str]) -> bool:
    ref = (rs.get("conditions") or {}).get("ref_name") or {}
    types = {r.get("type") for r in rs.get("rules") or [] if isinstance(r, dict)}
    return (rs.get("enforcement") == "active" and rs.get("target") == target
            and "~ALL" in (ref.get("include") or []) and set(ref.get("exclude") or []) <= excluded
            and needed <= types)


def confined(profile: Profile, rulesets: list[dict], hidden_ok: bool = False, kind: Tier = Tier.STANDARD) -> str | None:
    """None if the bot is kept inside the namespace; else the plain reason it is not. `hidden_ok`: the repo is named in write.push.allow (the operator
    verified its bypass lists when onboarding it), so a list the Pusher's token cannot see is accepted (a visible one is
    still checked)."""
    ns = f"refs/heads/{profile.namespace}"
    for what, target, needed, excluded in (("branches", "branch", BRANCH_RULES, {ns}), ("tags", "tag", TAG_RULES, set())):
        hits = [r for r in rulesets if _covers(r, target, needed, excluded)]
        if not hits:
            return f"no active ruleset locks {what} outside {profile.namespace}"
        if not any(_bypass_ok(r, profile, hidden_ok, kind) for r in hits):
            return (f"the {what} ruleset lets something other than the admin role bypass it (or hides who can)"
                    + (", or its bypass is not pull-request mode" if kind != Tier.STANDARD else ""))
    if kind == Tier.POLICY and not _requires_paths_check(rulesets):
        return f"the policy remote must require the `{PATHS_CHECK}` status check on its default branch"
    return None


async def fetch(request: Request, repo: str) -> list[dict]:
    """Every ruleset of the repo, in full. GitHub errors become fixed words; the answer is trusted by nothing else."""
    r = await request("GET", f"/repos/{repo}/rulesets?per_page=100&includes_parents=false")
    if r.status_code != 200 or not isinstance(r.json(), list):
        raise GitHubError("github-refused")
    out = []
    for s in r.json():
        d = await request("GET", f"/repos/{repo}/rulesets/{int(s['id'])}")
        if d.status_code != 200 or not isinstance(d.json(), dict):
            raise GitHubError("github-refused")
        out.append(d.json())
    return out


async def fetch_names(request: Request, repo: str) -> list[dict]:
    r = await request("GET", f"/repos/{repo}/rulesets?per_page=100&includes_parents=false")
    if r.status_code != 200 or not isinstance(r.json(), list):
        raise GitHubError("github-refused")
    return r.json()


_SECRET = re.compile(r"secrets\.(?!GITHUB_TOKEN\b)[A-Za-z_]|secrets:\s*inherit")


def _glob(pattern: str) -> re.Pattern[str]:
    """A workflow branch filter: `*` stops at `/`, `**` does not."""
    return re.compile("".join(".*" if t == "**" else "[^/]*" if t == "*" else re.escape(t)
                              for t in re.split(r"(\*\*|\*)", pattern)))


def ci_findings(files: dict[str, str], namespace: str = "ta/**") -> list[str]:
    """Workflows that would run, with a non-default secret, when the bot pushes to or opens a PR from the namespace."""
    sample = namespace.removesuffix("**") + "x"
    out = []
    for name, text in sorted(files.items()):
        if not _SECRET.search(text):
            continue
        try:
            doc = yaml.safe_load(text) or {}
            on = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
        except yaml.YAMLError:
            out.append(f"{name}: unparseable, cannot tell")
            continue
        trig: dict[str, Any] = ({on: {}} if isinstance(on, str) else {k: {} for k in on} if isinstance(on, list)
                                else {k: v or {} for k, v in on.items()} if isinstance(on, dict) else {})
        if "pull_request_target" in trig:
            out.append(f"{name}: pull_request_target runs with secrets on PRs from the namespace")
        if "push" in trig:
            cfg = trig["push"] if isinstance(trig["push"], dict) else {}
            ign, only = cfg.get("branches-ignore"), cfg.get("branches")
            if only is not None and not any(_glob(p).fullmatch(sample) for p in only):
                continue
            if ign and any(_glob(p).fullmatch(sample) for p in ign):
                continue
            if "tags" in cfg and only is None and ign is None:
                continue  # tag-only trigger: a branch push does not run it
            out.append(f"{name}: push runs on {namespace} with secrets")
    return out


def static_findings(files: dict[str, str], static: list[str], namespace: str = "ta/**") -> list[str]:
    """Critical repos (D20): every workflow that would fire for an agent push to the namespace, or a PR from it, must be
    one the policy lists as static (lint, schema, dry run). Secrets or not: builds and tests run only after the human merge."""
    sample, ok, out = namespace.removesuffix("**") + "x", {s.lower() for s in static}, []
    for name, text in sorted(files.items()):
        if name.rsplit("/", 1)[-1].lower() in ok or name.lower() in ok:
            continue
        try:
            doc = yaml.safe_load(text) or {}
            on = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
        except yaml.YAMLError:
            out.append(f"{name}: unparseable, cannot tell")
            continue
        trig: dict[str, Any] = ({on: {}} if isinstance(on, str) else {k: {} for k in on} if isinstance(on, list)
                                else {k: v or {} for k, v in on.items()} if isinstance(on, dict) else {})
        fires = bool({"pull_request", "pull_request_target"} & set(trig))  # a PR from the namespace: the head cannot be filtered
        if "push" in trig:
            cfg = trig["push"] if isinstance(trig["push"], dict) else {}
            ign, only = cfg.get("branches-ignore"), cfg.get("branches")
            skipped = ((only is not None and not any(_glob(p).fullmatch(sample) for p in only))
                       or bool(ign and any(_glob(p).fullmatch(sample) for p in ign))
                       or ("tags" in cfg and only is None and ign is None))
            fires = fires or not skipped
        if fires:
            out.append(f"{name}: runs for {namespace} and is not in {path(Policy, 'write.push.static_workflows')}")
    return out


async def workflows(request: Request, repo: str) -> dict[str, str]:
    """The repo's workflow files (needs contents read). No workflows directory is an empty answer."""
    r = await request("GET", f"/repos/{repo}/contents/.github/workflows")
    if r.status_code == 404:
        return {}
    if r.status_code != 200 or not isinstance(r.json(), list):
        raise GitHubError("github-refused")
    out = {}
    for f in r.json()[:50]:
        if f.get("type") == "file" and str(f.get("name", "")).endswith((".yml", ".yaml")):
            raw = await request("GET", f"/repos/{repo}/contents/.github/workflows/{f['name']}",
                                headers={"Accept": "application/vnd.github.raw+json"})
            if raw.status_code != 200:
                raise GitHubError("github-refused")
            out[str(f["name"])] = raw.text[:200_000]
    return out
