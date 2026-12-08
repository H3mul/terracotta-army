"""Dispatch-time checks for a code-outcome workflow (ta-v1-scope-reset A2).

`preflight` asks the broker's read-only `GET /c/v1/push-eligible` for every target repo and refuses the dispatch with
`repo_not_onboarded` before any pod starts. Unreachable or odd answers refuse too (fail closed). `harvest` keeps a run's
work when eligibility is lost mid-way: a tarball of the checkout (branch and commits included), so the run can end
`needs_human` and the operator pulls it from there (A5). The controller holds no GitHub credential and writes nothing to GitHub.
"""

from __future__ import annotations

import pathlib
import re
import tarfile
from dataclasses import dataclass

import httpx

REPO = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
NOT_ONBOARDED = "repo_not_onboarded"
REASONS = {"ok", "stopped", "not_listed", "denied", "not_confined", "push_tier_off"}  # the broker's fixed words


@dataclass(frozen=True)
class Verdict:
    ok: bool
    refusal: str = ""  # "" or repo_not_onboarded
    repo: str = ""  # the first repo that failed
    reason: str = ""  # the broker's fixed word, or `unreachable` / `bad_answer`


async def preflight(broker: str, token_path: str, repos: list[str], http: httpx.AsyncClient) -> Verdict:
    token = pathlib.Path(token_path).read_text().strip()
    for repo in repos:
        if not REPO.fullmatch(repo):
            return Verdict(False, NOT_ONBOARDED, repo, "bad_answer")
        try:
            r = await http.get(f"{broker}/c/v1/push-eligible", params={"repo": repo}, headers={
                "Authorization": f"Bearer {token}", "X-Contract-Version": "1"})
            out = r.json() if r.status_code == 200 else {}
        except (httpx.HTTPError, ValueError):
            return Verdict(False, NOT_ONBOARDED, repo, "unreachable")
        if not isinstance(out, dict) or not isinstance(out.get("eligible"), bool):
            return Verdict(False, NOT_ONBOARDED, repo, "bad_answer")
        if not out["eligible"]:
            reason = out.get("reason")
            return Verdict(False, NOT_ONBOARDED, repo, reason if reason in REASONS else "bad_answer")
    return Verdict(True)


def harvest(checkout: str, dest: str) -> str:
    """Tar the whole checkout (including .git, so the branch survives) to `dest`; returns the path. Never follows or stores links out of it."""
    src = pathlib.Path(checkout).resolve()
    if not (src / ".git").exists():
        raise ValueError("not a git checkout")
    out = pathlib.Path(dest)
    with tarfile.open(out, "w:gz") as t:
        t.add(src, arcname=src.name, filter=lambda i: None if i.issym() or i.islnk() else i)
    return str(out)
