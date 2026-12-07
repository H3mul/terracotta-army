"""`onboard` (module name kept from `harden`): confine repos, install the Apps, propose the policy change.

Operator-initiated only (the admin socket; the sandbox API has no route here). The one path is `apply_token`
(D21, D22): the operator's own OAuth token, piped from `scripts/onboard.sh`, is used for one call and never kept.
There is no Admin App and no device flow.
"""

from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Awaitable, Callable

from terracotta_general import policy_edit, ruleset
from terracotta_general.audit import AuditLog
from terracotta_general.github import GitHubError, Installation, OperatorClient, Token
from terracotta_general.policy import Policy
from terracotta_general.pushes import PushGrants

MAX_REPOS = 20


class Hardens:
    def __init__(self, client: OperatorClient, pushes: PushGrants, policy: Callable[[], Policy], audit: AuditLog,
                 paused: Callable[[], bool] = lambda: False, approvers: tuple[str, ...] = (),
                 policy_repo: str = "", policy_file: str = "deploy/broker.yaml",
                 reader_installation: Callable[[str], Awaitable[Installation | None]] | None = None):
        self._reader_inst = reader_installation  # the Reader App's installation on an owner (None: not offered)
        self._w, self._pushes, self._policy, self._audit, self._paused = client, pushes, policy, audit, paused
        self._approvers = frozenset(a.lower() for a in approvers)
        self._policy_repo, self._policy_file = policy_repo.lower(), policy_file
        self._notices: dict[str, str] = {}
        self._state: dict[str, dict] = {}  # request id -> {repos, state, reason, results, pr}

    async def dry_run(self, repo: str) -> dict:
        """What `apply` would change, with no token: the survey, and the rulesets it would write."""
        pol = self._policy()
        d = pol.push_eligible(repo)
        if not await self._pushes.covers(repo):  # the survey reads through the Pusher App, which cannot see the repo yet
            s = {"confined": "the Pusher App is not installed on this repo", "ci": [], "rulesets": [], "branches": []}
        else:
            s = await self._pushes.survey(repo)
        return {"repo": repo, "eligible": d.allowed, "why": d.reason, "confined": s["confined"], "ci": s["ci"],
                "ci_accepted": pol.ci_accepted(repo), "have": s["rulesets"], "branches": s["branches"],
                "will_write": [b["name"] for b in ruleset.build(pol.write.push.profile)],
                "pusher_installed": await self._pushes.covers(repo)}

    def status(self, rid: str) -> dict | None:
        v = self._state.get(rid)
        return None if v is None else {"id": rid, **v}

    @property
    def policy_repo(self) -> str:
        return self._policy_repo

    def feed(self) -> list[dict]:
        return [{"id": k, "text": t} for k, t in self._notices.items()]

    def _notice(self, nid: str, text: str) -> None:
        self._notices[nid] = re.sub(r"[^A-Za-z0-9 ._:/,()+'-]", "", text)[:300]
        while len(self._notices) > 20:
            del self._notices[next(iter(self._notices))]

    async def apply_token(self, repos: list[str], token: str, caller: str = "operator") -> dict:
        """D21: onboard with the operator's own OAuth token (`gh auth token`, piped over the operator SSH).

        Rulesets, read-back (an OAuth `repo` token sees the bypass lists the Pusher's cannot, so the verdict is
        attested here), the Pusher and Reader installs (only an OAuth token may make that call), one policy PR. The token lives in this call: it is never
        logged, audited, stored or put in an exception; it is the operator's own `gh` login, so it is not revoked.
        Seam: the broker's own OAuth flow calls this with its ephemeral token (and runs its flow-end after).
        """
        repos = list(dict.fromkeys(r.lower() for r in repos))
        if not 1 <= len(repos) <= MAX_REPOS:
            raise PermissionError(f"onboard takes 1 to {MAX_REPOS} repos at a time")
        if self._paused():
            raise PermissionError("emergency stop is active")
        user = await self._w.login(token)
        if self._approvers and user.lower() not in self._approvers:
            raise PermissionError("that token is not an operator login")
        rid = secrets.token_hex(4)
        st = self._state[rid] = {"repos": repos, "state": "pending", "reason": "", "results": {}, "pr": ""}
        ok: list[str] = []
        for repo in repos:
            self._audit.write("harden", request=rid, repo=repo, state="started", caller=caller)
            good, text = await self._one_token(rid, repo, token)
            st["results"][repo] = text
            if good:
                ok.append(repo)
        pr = await self._policy_pr(rid, token, ok) if ok else ""
        state = "done" if ok else "failed"
        reason = (st["results"][repos[0]].removeprefix("failed: ") if len(repos) == 1 and not ok
                  else f"{len(ok)} of {len(repos)} onboarded") + (f"; {pr}" if pr else "")
        st.update(state=state, reason=reason)
        self._audit.write("harden", request=rid, repo=repos[0], state=state, reason=reason[:200])
        if ok:
            self._notice(rid, f"Onboarded for agent pushes: {', '.join(ok[:8])}" + (f" (+{len(ok) - 8} more)" if len(ok) > 8 else "") + f". {pr}")
        return {"id": rid, **st}

    async def _one_token(self, rid: str, repo: str, token: str) -> tuple[bool, str]:
        """One repo with an operator token: rulesets, read-back and attestation, installs. Never raises GitHubError."""
        owner = repo.split("/", 1)[0]
        try:
            profile = self._policy().write.push.profile
            req = self._w.requester(Token(token, 0.0, frozenset()))
            await ruleset.apply(req, repo, profile)
            why = ruleset.confined(profile, await ruleset.fetch(req, repo))
            self._pushes.attest(repo, why is None)
            notes = []
            if why:
                notes.append(f"Apps not installed: rulesets are not confined ({why})")
            else:
                rep = await self._w.repo_id(token, repo)
                if rep is None:
                    raise GitHubError("repo-not-found")
                for app, inst in (("Pusher", await self._pushes.installation(owner)),
                                  ("Reader", await self._reader_inst(owner) if self._reader_inst else None)):
                    if inst is None:
                        notes.append(f"{app} App is not installed on {owner}: install it from GitHub first")
                    elif inst.selection != "all" and not (app == "Pusher" and await self._pushes.covers(repo)):
                        if await self._w.add_repo(token, inst.id, rep):
                            self._audit.write("harden", request=rid, repo=repo, state="installed", reason=app.lower())
                        else:
                            self._audit.write("harden", request=rid, repo=repo, state="install-refused",
                                              reason=f"{app.lower()}: {getattr(self._w, 'last_add', '')}")
                            notes.append(f"{app} App: GitHub refused ({getattr(self._w, 'last_add', '')}), add {repo} yourself")
            left = await self._pushes.assess(repo)
            outcome = ("hardened" if left is None else f"applied, still not eligible: {left}") + "".join(f"; {n}" for n in notes)
            self._audit.write("harden", request=rid, repo=repo, state="done", reason=outcome[:200])
            return True, outcome
        except GitHubError as e:
            self._audit.write("harden", request=rid, repo=repo, state="failed", reason=str(e)[:200])
            return False, f"failed: {e}"

    async def _policy_pr(self, rid: str, token: str, repos: list[str]) -> str:
        """One PR to the policy repo adding the repos to write.push.allow. Returns a note ("" if not configured)."""
        if not self._policy_repo:
            return ""
        pol, add, skip = self._policy(), [], []
        for r in repos:
            d = pol.push_eligible(r)
            if d.allowed:
                skip.append(f"{r} already allowed")
            elif d.reason.startswith("no write.push.allow"):
                add.append(r)
            else:
                skip.append(f"{r} {d.reason}")
        if not add:
            return "no policy change needed (" + "; ".join(skip) + ")"
        try:
            req = self._w.requester(Token(token, 0.0, frozenset()))  # the operator's own token: it cannot be narrowed
            repo = self._policy_repo
            info = await req("GET", f"/repos/{repo}")
            base = str(info.json()["default_branch"])
            f = await req("GET", f"/repos/{repo}/contents/{self._policy_file}?ref={base}")
            doc = f.json()
            edited = policy_edit.add_allow(base64.b64decode(doc["content"]).decode(), add)
            if edited is None:
                return f"policy PR not opened: {self._policy_file} has no editable write.push.allow list; add {', '.join(add)}"
            sha = (await req("GET", f"/repos/{repo}/git/ref/heads/{base}")).json()["object"]["sha"]
            branch = f"onboard/{add[0].replace('/', '-')}-{rid}" if len(add) == 1 else f"onboard/bulk-{rid}"
            if (await req("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})).status_code != 201:
                raise GitHubError("github-refused")
            put = await req("PUT", f"/repos/{repo}/contents/{self._policy_file}", json={
                "message": f"Onboard {len(add)} repo(s) for agent pushes", "branch": branch, "sha": doc["sha"],
                "content": base64.b64encode(edited.encode()).decode()})
            body = "Adds to `write.push.allow` (merging is the approval):\n\n" + "\n".join(f"- {r}" for r in add)
            pr = await req("POST", f"/repos/{repo}/pulls", json={
                "title": f"Onboard for agent pushes: {', '.join(add[:3])}" + (" ..." if len(add) > 3 else ""),
                "head": branch, "base": base, "body": body})
            if put.status_code not in (200, 201) or pr.status_code != 201:
                raise GitHubError("github-refused")
            url = f"https://github.com/{repo}/pull/{int(pr.json()['number'])}"  # built here, not taken from the answer
            self._state[rid]["pr"] = url
            self._audit.write("harden", request=rid, repo=add[0], state="policy-pr", reason=url[:200])
            return f"policy PR: {url} (merge it to allow pushes)"
        except (GitHubError, KeyError, ValueError, TypeError):
            return f"policy PR not opened: add {', '.join(add)} to write.push.allow yourself"
