"""`repo-onboard check`: what the repo looks like now and what onboarding would do. Read-only.

Onboarding itself is manual: `ta-policy/tools/repo_onboard.py` on the operator's machine (ta-v1-scope-reset A14).
The broker only follows policy and verifies confinement; it never writes rulesets, installs or policy PRs.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from terracotta_general import ruleset
from terracotta_general.policy import Policy, Tier
from terracotta_general.pushes import PushGrants

MAX_REPOS = 20


class Hardens:
    def __init__(self, pushes: PushGrants, policy: Callable[[], Policy]):
        self._pushes, self._policy = pushes, policy

    async def dry_run(self, repo: str) -> dict[str, Any]:
        """The survey, and the rulesets the onboarding script would write."""
        pol = self._policy()
        d = pol.gate_eligible(repo)
        if not d.allowed:
            d = pol.push_eligible(repo)
        if not await self._pushes.covers(repo):  # the survey reads through the Pusher App, which cannot see the repo yet
            s = {"confined": "the Pusher App is not installed on this repo", "ci": [], "rulesets": [], "branches": []}
        else:
            s = await self._pushes.survey(repo)
        gate = pol.gate_eligible(repo).allowed
        return {"repo": repo, "eligible": d.allowed, "why": d.reason, "confined": None if gate else s["confined"], "ci": s["ci"],
                "ci_accepted": pol.ci_accepted(repo), "have": s["rulesets"], "branches": s["branches"],
                "kind": Tier.GATE if gate else pol.push_kind(repo),
                "will_write": [] if gate else [b["name"] for b in ruleset.build(pol.write.push.profile)],
                "pusher_installed": await self._pushes.covers(repo)}
