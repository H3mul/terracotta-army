"""The two HTTP surfaces: the sandbox API (TCP, authenticated) and the admin API (unix socket)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Awaitable, Callable
from enum import StrEnum
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from terracotta_general import CONTRACT_VERSION
from terracotta_general.broker import Broker
from terracotta_general.credential import serve_credential
from terracotta_general.gate.dryrun import dry_run
from terracotta_general.github import GitHubError
from terracotta_general.keys import KeysError
from terracotta_general.lifecycle import digest
from terracotta_general.policy import Code
from terracotta_general.repo import parse_repo

MIN_CONTRACT = CONTRACT_VERSION  # callers older than this get 426
class Eligibility(StrEnum):
    """The fixed words of `/v1/push-eligible` `reason` (the OpenAPI enum is checked against this)."""

    OK = "ok"
    STOPPED = "stopped"
    NOT_LISTED = "not_listed"
    DENIED = "denied"


MAX_REPOS = 20  # `repo-onboard check` takes this many repos at once


REFUSALS_PER_MINUTE = 60  # audit budget for refusals that need no credential to cause


def _refuse(b: Broker, code: int, reason: str, caller: str = "-", budgeted: bool = False) -> JSONResponse:
    """`budgeted` refusals (before the caller is known) are audited up to a per-minute budget, then
    counted and summarised, so the sandbox cannot fill the audit volume by sending garbage."""
    if budgeted:
        minute = int(time.time() // 60)
        win = b.refusals
        if win[0] != minute:
            if win[2]:
                b.audit.write("refused", caller="-", status=429, reason=f"suppressed {win[2]} refusals")
            win[:] = [minute, 0, 0]
        win[1] += 1
        if win[1] > REFUSALS_PER_MINUTE:
            win[2] += 1
            return JSONResponse({"error": reason}, status_code=code)
    b.audit.write("refused", caller=caller, status=code, reason=reason)
    return JSONResponse({"error": reason}, status_code=code)


def _need[T](value: T | None, what: str) -> T:
    """Wiring mistakes are bugs, not user errors: the daemon always builds the broker fully."""
    if value is None:
        raise RuntimeError(f"broker was built without {what}")
    return value


async def _body(request: Request) -> dict[str, Any] | None:
    try:
        d = await request.json()
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _bad(msg: str) -> JSONResponse:
    return JSONResponse({"error": msg}, status_code=400)




def _valid_repo(v: object) -> str | None:
    try:
        return parse_repo(v).lower() if isinstance(v, str) else None
    except ValueError:
        return None


async def authenticate(b: Broker, request: Request, role: str = "sandbox") -> JSONResponse | str:
    """Returns the caller identity, or the refusal response. `role` picks the one identity allowed."""
    raw = request.headers.get("x-contract-version", "")
    if not re.fullmatch(r"[0-9]{1,6}", raw):
        return _refuse(b, 400, "missing or invalid X-Contract-Version", budgeted=True)
    if int(raw) < MIN_CONTRACT:
        return _refuse(b, 426, f"contract version {raw} is below minimum {MIN_CONTRACT}", budgeted=True)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return _refuse(b, 401, "missing bearer token", budgeted=True)
    who = await b.auth.identify(token)
    if who is None:
        return _refuse(b, 401, "token not valid", budgeted=True)
    if who != {"controller": b.controller_identity, "gate": b.gate_identity}.get(role, b.sandbox_identity):
        return _refuse(b, 403, f"caller is not the {role} identity", caller=who, budgeted=True)
    return who


INVALID_REANNOUNCE = 3600.0  # seconds between audit lines while the policy tree stays invalid


async def apply_policy(b: Broker) -> bool:
    """Re-read the policy tree and finish applying it. Level-triggered: a change stays `pending`
    until every token the new policy forbids is revoked, whatever one poll hits."""
    life = _need(b.life, 'lifecycle')
    old = life.reload()
    now = life._clock()
    if life.invalid and now - life.announced >= INVALID_REANNOUNCE:
        life.announced = now
        b.audit.write("policy", caller="policy-file",
                      reason=f"invalid, keeping {digest(life.active)}: {life.invalid[1]}"[:200])
    if old is not None:
        b.audit.write("policy", caller="policy-file", reason=f"applied {digest(old)} -> {digest(life.active)}")
    if not life.pending:
        return False
    pol, ok = life.active, True
    for repo in b.reads.repos() if b.reads else []:
        if not pol.decide_read(repo).allowed:
            try:
                await _revoke(b, repo)
            except Exception as e:  # noqa: BLE001 - one token must not stop the others
                ok = False
                b.audit.write("refused", repo=repo, level="read", reason=str(e)[:200])
    life.pending = not ok
    return True


async def _revoke(b: Broker, repo: str) -> int:
    return await b.reads.revoke(repo) if b.reads else 0


BUDGET_FRESH = 300.0  # a gate report older than this is "unknown", not a number that may be wrong


def _budget(b: Broker, pol: Any, repo: str) -> dict[str, Any] | str:
    """The repo's push budget from the gate's last report: counted, limit, remaining, and seconds until the oldest counted push ages out."""
    r = b.budget
    if not r or time.time() - r["received"] > BUDGET_FRESH:
        return "unknown"
    limit, n, oldest = pol.per_repo_per_day(repo), int(r["repos"].get(repo, 0)), r["oldest"].get(repo)
    now = r["at"] + (time.time() - r["received"])  # the gate's clock, advanced by the time since the report
    return {"counted": n, "limit": limit, "remaining": max(0, limit - n), "resets_in": max(0, int(oldest + 86400 - now)) if oldest else 0}


def sandbox_app(b: Broker) -> Starlette:
    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    async def credential(request: Request) -> JSONResponse:
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        try:
            body = json.loads(await request.body())
            host, path, username = body["host"], body["path"], body.get("username", "")
            if not all(isinstance(x, str) for x in (host, path, username)):  # an older helper may also send `request`: ignored
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return _refuse(b, 400, "body must be JSON with string host and path", caller=who)
        status_code, out = await serve_credential(b, host, path, username, who)
        return JSONResponse(out, status_code=status_code)

    async def status(request: Request) -> JSONResponse:
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        return JSONResponse({"contract": CONTRACT_VERSION})

    async def pending(request: Request) -> JSONResponse:
        """Controller only, read-only: approvals waiting for a human, as broker-built cards."""
        who = await authenticate(b, request, "controller")
        if isinstance(who, JSONResponse):
            return who
        return JSONResponse({"pending": [], "resolved": [], "notices": (b.notices.feed() if b.notices else [])
                            + (b.watch.feed() if b.watch else [])})

    def push_eligible(role: str) -> Callable[[Request], Awaitable[JSONResponse]]:
        async def handler(request: Request) -> JSONResponse:
            """Read-only: does the git gate serve this repo (a member with push enabled)? Fixed-word reasons.
            The controller asks before dispatch (A2); the workspace asks in `ws repo remote refresh`."""
            who = await authenticate(b, request, role)
            if isinstance(who, JSONResponse):
                return who
            repo = _valid_repo(request.query_params.get("repo"))
            if repo is None:
                return _refuse(b, 400, "query must carry repo=owner/name", caller=who)
            if b.life and b.life.stopped:
                return JSONResponse({"eligible": False, "reason": Eligibility.STOPPED})
            d = b.policy().gate_eligible(repo)
            if d.allowed:
                return JSONResponse({"eligible": True, "reason": Eligibility.OK, "kind": "gate"})
            return JSONResponse({"eligible": False, "reason": Eligibility.NOT_LISTED if d.code is Code.NOT_LISTED else Eligibility.DENIED})
        return handler

    async def repo_policy(request: Request) -> JSONResponse:
        """Read-only: what the sandbox may do with a repo, from the active policy (ta-git-gate 7.11), and with `ref` (and `path`,
        `force`, `delete`, `default`) the gate's own policy rules as a dry run (7.13). A non-member and a repo no document names
        get the same answer, so it never says whether a private repo exists. Nothing here is a credential."""
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        repo = _valid_repo(request.query_params.get("repo"))
        if repo is None:
            return _refuse(b, 400, "query must carry repo=owner/name", caller=who)
        if b.life and b.life.stopped:
            return JSONResponse({"hint": "the broker is stopped"}, status_code=403)
        pol = b.policy()
        b.audit.write("repo-policy", repo=repo, caller=who)
        g = pol.grants(repo)
        if g is None:
            return JSONResponse({"member": False, "reason": Eligibility.NOT_LISTED}, status_code=404)
        gate, n = pol.gate(repo), pol.notify(repo)
        out: dict[str, Any] = {
            "member": True, "policy": pol.version(), "read": {"enabled": g.read.enabled},
            "push": {"enabled": g.push.enabled, "allowed_refs": list(gate.allowed_refs), "denied_refs": list(gate.denied_refs),
                     "paths": None if gate.paths is None else list(gate.paths), "allow_force": gate.allow_force,
                     "allow_delete": gate.allow_delete, "per_repo_per_day": pol.per_repo_per_day(repo)},
            "notify": {"channel": n.channel or "", "events": sorted(str(e) for e in n.events)}}
        out["budget"] = _budget(b, pol, repo)
        ref = request.query_params.get("ref")
        if ref is not None:
            default = request.query_params.get("default") or "main"
            if not g.push.enabled:
                out["dry_run"] = {"verdict": "refused", "rule": "not-eligible", "text": "its GitRepo document switches `push` off"}
            else:
                v = dry_run(gate, ref, default, request.query_params.getlist("path"), request.query_params.get("force") == "1",
                            request.query_params.get("delete") == "1")
                out["dry_run"] = {"verdict": "allowed" if v.ok else "refused", "rule": v.rule, "text": v.reason, "default_branch": default,
                                  "note": "a policy check: the gate also inspects commit contents and stays the enforcer"}
        return JSONResponse(out)

    async def service_policy(request: Request) -> Response:
        """Gate only: the policy release the broker applied (its manifest and asset), so the gate has one source and one pin.
        The ETag is the version; an unchanged one answers 304."""
        who = await authenticate(b, request, "gate")
        if isinstance(who, JSONResponse):
            return who
        bundle = b.policy_source.bundle() if b.policy_source else None
        if bundle is None:
            return JSONResponse({"hint": "the broker has no policy release to serve"}, status_code=503)
        etag = f'"{bundle["version"]}"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return JSONResponse(bundle, headers={"ETag": etag})

    async def service_report(request: Request) -> JSONResponse:
        """Gate only: its push counters, so `repo-policy` can show the remaining budget. Kept in memory, last report wins."""
        who = await authenticate(b, request, "gate")
        if isinstance(who, JSONResponse):
            return who
        d = await _body(request)
        try:
            assert d is not None and isinstance(d["at"], (int, float)) and not isinstance(d["at"], bool)
            repos = {k: int(v) for k, v in d["repos"].items() if _valid_repo(k) == k and not isinstance(v, bool)}
            oldest = {k: float(v) for k, v in d["oldest"].items() if _valid_repo(k) == k}
            assert len(d["repos"]) <= 500 and len(d["oldest"]) <= 500
        except (AssertionError, KeyError, TypeError, ValueError, AttributeError):
            return _refuse(b, 400, "body must be JSON: at, repos {repo: count}, oldest {repo: time}", caller=who)
        b.budget = {"at": float(d["at"]), "repos": repos, "oldest": oldest, "received": time.time()}
        return JSONResponse({"ok": True})

    async def workspace_tools(request: Request) -> JSONResponse:
        """Read-only: the extra tools the workspace may install, from the active policy (WorkspaceTool documents): mise spec, exact
        version and checksums. The workspace pins exactly these; there is nothing to ask for here (ta-policy-tree T13)."""
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        if b.life and b.life.stopped:
            return JSONResponse({"hint": "the broker is stopped"}, status_code=403)
        pol = b.policy()
        return JSONResponse({"policy": pol.version(), "tools": pol.workspace_tools()})

    async def notify(request: Request) -> JSONResponse:
        """The agent says a pull request is ready; the broker checks it and has the controller post the link."""
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        d = await _body(request)
        repo = _valid_repo(d.get("repo")) if d is not None else None
        num = d.get("number") if d is not None else None
        if d is None or d.get("kind") != "pr" or repo is None or not isinstance(num, int) or isinstance(num, bool) or not 0 < num < 10**8:
            return _refuse(b, 400, "body must be JSON: kind pr, repo owner/name, integer number", caller=who)
        if b.notices is None or (b.life and b.life.stopped):
            return JSONResponse({"hint": "notices are not available right now"}, status_code=403)
        why = await b.notices.pr_notice(repo, num)
        if why:
            b.audit.write("denied", repo=repo, level="push", caller=who, reason=f"notify: {why}")
            return JSONResponse({"hint": "no notice posted: only open pull requests from an allowed branch on a repo the gate serves are announced"},
                                status_code=403)
        return JSONResponse({"posted": True})

    async def pr_status(request: Request) -> JSONResponse:
        """Read-only: where an agent's PR stands (pending, merged, needs-human, failed, closed). The broker reads GitHub
        itself; the sandbox names only a repo and a number (ta-spec-submissions D4)."""
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        repo = _valid_repo(request.query_params.get("repo"))
        n = request.query_params.get("number", "")
        if repo is None or not n.isdigit() or not 0 < int(n) < 10**8:
            return _refuse(b, 400, "query must carry repo=owner/name and number=<integer>", caller=who)
        st = await b.notices.pr_status(repo, int(n)) if b.notices is not None and not (b.life and b.life.stopped) else None
        if st is None:
            return JSONResponse({"hint": "no status: only pull requests from an allowed branch on a repo the gate serves can be read"}, status_code=403)
        return JSONResponse(st)

    return Starlette(routes=[
        Route("/healthz", healthz),
        Route("/v1/pr-status", pr_status),
        Route("/v1/repo-policy", repo_policy),
        Route("/s/v1/policy", service_policy),
        Route("/s/v1/report", service_report, methods=["POST"]),
        Route("/v1/workspace-tools", workspace_tools),
        Route("/v1/credential", credential, methods=["POST"]),
        Route("/v1/notify", notify, methods=["POST"]),
        Route("/v1/status", status),
        Route("/c/v1/pending", pending),
        Route("/c/v1/push-eligible", push_eligible("controller")),
        Route("/v1/push-eligible", push_eligible("sandbox")),
    ])


def admin_app(b: Broker) -> Starlette:
    async def status(_: Request) -> JSONResponse:
        return JSONResponse({
            "contract": CONTRACT_VERSION,
            "stopped": bool(b.life and b.life.stopped),
            "policy_invalid": b.life.invalid[0] if b.life and b.life.invalid else None,
            "policy_version": b.life.policy().version() if b.life else None,
            "audit": dict(zip(("records", "last"), b.audit.head, strict=True)),
            "operators": b.keys.users if b.keys else [],
            "members": len(b.policy().repos),
            "app_warnings": b.watch.lines() if b.watch else [],
            "reads": b.reads.repos() if b.reads else [],
            "notices": b.notices is not None,
        })

    async def check(request: Request) -> JSONResponse:
        repo = _valid_repo(request.query_params.get("repo", ""))
        if repo is None:
            return _bad("repo must be owner/name")
        pol = b.policy()
        return JSONResponse({
            "repo": repo,
            "member": pol.member(repo) is not None,
            "read": pol.decide_read(repo).reason,
            "push": pol.gate_eligible(repo).reason,
            "allowed": {"read": pol.decide_read(repo).allowed, "push": pol.gate_eligible(repo).allowed},
            "read_token_held": repo in (b.reads.repos() if b.reads else []),
        })

    async def revoke(request: Request) -> JSONResponse:
        d = await _body(request)
        repo = _valid_repo(d.get("repo")) if d else None
        if repo is None:
            return _bad("body must be JSON with repo (owner/name)")
        return JSONResponse({"revoked": await _revoke(b, repo)})

    async def onboard_list(_: Request) -> JSONResponse:
        p = _need(b.notices, "a Pusher App")
        pol = b.policy()
        try:
            repos = (await p.installed_repos())[:100]
        except GitHubError as e:
            return JSONResponse({"error": str(e)}, status_code=502)
        return JSONResponse({"repos": [{"repo": r, "state": "member, served by the gate" if pol.gate_eligible(r).allowed
                                        else "member" if pol.member(r) else "not a member (no GitRepo document)"} for r in repos]})

    async def onboard_check(request: Request) -> JSONResponse:
        d = await _body(request)
        raw = d.get("repos") if d is not None else None
        checked = [_valid_repo(x) for x in raw] if isinstance(raw, list) and 1 <= len(raw) <= MAX_REPOS else []
        repos = [r for r in checked if r]
        if d is None or not repos or len(repos) != len(checked):
            return _bad(f"body must be JSON with repos (1 to {MAX_REPOS} owner/name)")
        if b.notices is None:
            return JSONResponse({"error": "check needs the Pusher App"}, status_code=501)
        pol = b.policy()
        try:
            return JSONResponse({"repos": [{"repo": r, "member": pol.member(r) is not None, "eligible": pol.gate_eligible(r).allowed,
                                            "why": pol.gate_eligible(r).reason, "pusher_installed": await b.notices.covers(r)} for r in repos]})
        except GitHubError as e:
            return JSONResponse({"error": str(e)}, status_code=502)

    async def keys_refresh(_: Request) -> JSONResponse:
        if b.keys is None:
            return JSONResponse({"error": "no operator GitHub users configured (TG_OPERATOR_GITHUB_USERS)"},
                                status_code=501)
        try:
            return JSONResponse({"fingerprints": await b.keys.refresh()})
        except KeysError as e:
            return JSONResponse({"error": f"{e}; the previous keys stay in force"}, status_code=502)

    async def policy_show(_: Request) -> JSONResponse:
        life = _need(b.life, 'lifecycle')
        return JSONResponse({"active": digest(life.active), "version": life.active.version(), "applied_at": life.applied_at,
                             "invalid": life.invalid and {"since": life.invalid[0], "why": life.invalid[1]}})

    async def stop(_: Request) -> JSONResponse:
        """Flag first so nothing more is served even if a later step fails; every step runs even if
        an earlier one fails, and the whole thing is safe to repeat."""
        life = _need(b.life, 'lifecycle')
        saved = life.set_stopped(True)
        b.audit.write("stop", caller="operator")
        errors, revoked, suspended = [] if saved else ["state-not-saved"], 0, 0
        try:
            revoked = await b.reads.revoke_all() if b.reads else 0
            if b.reads and b.reads.pending():
                errors.append("read-token-revoke-pending")
        except GitHubError as e:
            errors.append(str(e))
        try:
            done, handled = set(life.suspended), set()
            for app in (_need(b.app, 'a GitHub app'), b.pusher):  # the Pusher's installations too: the gate mints its write tokens with that key
                if app is None:
                    continue
                for inst in await app.installations():
                    if inst.id in handled or (inst.suspended and inst.id not in done):
                        continue  # seen through the other App, or suspended by the operator: not ours to resume later
                    handled.add(inst.id)
                    try:
                        await app.set_suspended(inst.id, True)
                    except GitHubError as e:
                        errors.append(str(e))
                        continue
                    done.add(inst.id)
                    suspended += 1
            if not life.set_suspended(sorted(done)) and "state-not-saved" not in errors:
                errors.append("state-not-saved")
        except GitHubError as e:
            errors.append(str(e))
        return JSONResponse({"revoked": revoked, "suspended": suspended, "errors": errors})

    async def resume(_: Request) -> JSONResponse:
        life = _need(b.life, 'lifecycle')
        try:
            app = _need(b.app, 'a GitHub app')
            for inst_id in list(life.suspended):  # only what `stop` suspended
                try:
                    await app.set_suspended(inst_id, False)
                except GitHubError:
                    if b.pusher is None:
                        raise
                    await b.pusher.set_suspended(inst_id, False)  # it was one of the Pusher App's
                life.set_suspended([i for i in life.suspended if i != inst_id])
        except GitHubError as e:  # stay stopped: serving on half-suspended installations is worse
            return JSONResponse({"error": f"{e}; still stopped, try again"}, status_code=502)
        life.set_stopped(False)
        b.audit.write("resume", caller="operator")
        return JSONResponse({"stopped": False})

    return Starlette(routes=[
        Route("/admin/status", status),
        Route("/admin/stop", stop, methods=["POST"]),
        Route("/admin/resume", resume, methods=["POST"]),
        Route("/admin/policy", policy_show),
        Route("/admin/check", check),
        Route("/admin/revoke", revoke, methods=["POST"]),
        Route("/admin/repo-onboard", onboard_check, methods=["POST"]),  # check only (A14)
        Route("/admin/repo-onboard/list", onboard_list),
        Route("/admin/keys/refresh", keys_refresh, methods=["POST"]),
    ])
