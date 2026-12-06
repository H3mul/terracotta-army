"""The two HTTP surfaces: the sandbox API (TCP, authenticated) and the admin API (unix socket)."""

from __future__ import annotations

import json
import re
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from terracotta_general import CONTRACT_VERSION, ruleset
from terracotta_general.broker import Broker
from terracotta_general.credential import serve_credential
from terracotta_general.github import GitHubError
from terracotta_general.harden import MAX_REPOS
from terracotta_general.keys import KeysError
from terracotta_general.lifecycle import digest
from terracotta_general.repo import parse_repo
from terracotta_general.requests import APPROVAL_WINDOW, State, TransitionError
from terracotta_general.standing import READ_PERMS

MIN_CONTRACT = CONTRACT_VERSION  # callers older than this get 426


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


async def _body(request: Request) -> dict | None:
    try:
        d = await request.json()
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _bad(msg: str) -> JSONResponse:
    return JSONResponse({"error": msg}, status_code=400)


_TOKEN = re.compile(r"[A-Za-z0-9_]{20,255}")  # gho_..., ghp_..., github_pat_...: shape only, GitHub is the judge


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
    if who != (b.controller_identity if role == "controller" else b.sandbox_identity):
        return _refuse(b, 403, f"caller is not the {role} identity", caller=who, budgeted=True)
    return who


INVALID_REANNOUNCE = 3600.0  # seconds between audit lines while the policy file stays invalid


async def apply_policy(b: Broker) -> bool:
    """Re-read the policy file and finish applying it. Level-triggered: a change stays `pending`
    until every forbidden grant is revoked and the standing refresh worked, whatever one poll hits."""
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
    for r in b.store.active():
        if not pol.decide(r.repo, r.level).allowed:
            try:
                await _revoke(b, r.repo, r.level)
            except Exception as e:  # noqa: BLE001 - one grant must not stop the others
                ok = False
                b.audit.write("refused", repo=r.repo, level=r.level, reason=str(e)[:200])
    if b.writes:
        for r in b.store.all():  # a device flow still waiting must not finish against a policy that forbids it
            if r.level == "write" and r.state == State.PENDING and not pol.decide(r.repo, "write").allowed:
                await b.writes.revoke(r.repo)
    if b.pushes:
        try:
            await b.pushes.sweep()  # drops push tokens for repos the new policy no longer admits
        except GitHubError as e:
            ok = False
            b.audit.write("refused", level="push", reason=str(e))
    if b.standing:
        try:
            await b.standing.refresh()
        except GitHubError as e:
            ok = False
            b.audit.write("refused", level="standing", reason=str(e))
    life.pending = not ok
    return True


async def _revoke(b: Broker, repo: str, level: str | None) -> int:
    n = 0
    if b.grants and level in (None, "read"):
        n += await b.grants.revoke(repo, "read")
    if b.writes and level in (None, "write"):
        n += await b.writes.revoke(repo)
    if b.pushes and level in (None, "write", "push"):
        n += await b.pushes.revoke(repo)
    return n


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
            rid = body.get("request", "")
            if not all(isinstance(x, str) for x in (host, path, username, rid)) or (
                    rid and not re.fullmatch("[0-9a-f]{8}", rid)):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return _refuse(b, 400, "body must be JSON with string host and path", caller=who)
        status_code, out = await serve_credential(b, host, path, username, who, rid)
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
        out = b.writes.pending_cards() if b.writes else {"pending": [], "resolved": []}
        if b.hardens:
            more = b.hardens.pending_cards()
            out = {"pending": out["pending"] + more["pending"], "resolved": out["resolved"] + more["resolved"]}
        return JSONResponse({**out, "notices": (b.pushes.feed() if b.pushes else []) + (b.hardens.feed() if b.hardens else [])
                            + (b.watch.feed() if b.watch else [])})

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
        if b.pushes is None or (b.life and b.life.stopped):
            return JSONResponse({"hint": "notices are not available right now"}, status_code=403)
        why = await b.pushes.pr_notice(repo, num)
        if why:
            b.audit.write("denied", repo=repo, level="push", caller=who, reason=f"notify: {why}")
            return JSONResponse({"hint": "no notice posted: only open pull requests from ta/** on push-tier repos are announced"},
                                status_code=403)
        return JSONResponse({"posted": True})

    async def onboard(request: Request) -> JSONResponse:
        """The agent asks for repos to be onboarded; the operator approves with a card in chat and a phone login."""
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        d = await _body(request)
        raw = d.get("repos") if d is not None else None
        repos = [_valid_repo(x) for x in raw] if isinstance(raw, list) and 1 <= len(raw) <= MAX_REPOS else []
        if not repos or None in repos:
            return _refuse(b, 400, f"body must be JSON: repos, 1 to {MAX_REPOS} owner/name", caller=who)
        if b.hardens is None or (b.life and b.life.stopped):
            return JSONResponse({"hint": "onboarding is not available right now"}, status_code=403)
        try:
            rid, _ = await b.hardens.begin([r for r in repos if r], who, sandbox=True)
        except PermissionError as e:
            b.audit.write("denied", level="onboard", caller=who, reason=str(e)[:200])
            return JSONResponse({"hint": "request refused: the repos must already be allowed for agent pushes with the Pusher "
                                         "App installed; at most 5, one open request at a time, a daily limit"}, status_code=403)
        except GitHubError:
            return JSONResponse({"hint": "onboarding could not be started"}, status_code=502)
        return JSONResponse({"request": rid, "state": "pending",
                             "hint": "a card is waiting in chat for the operator; check with `ws onboard status ID`"}, status_code=202)

    async def onboard_status(request: Request) -> JSONResponse:
        who = await authenticate(b, request)
        if isinstance(who, JSONResponse):
            return who
        st = b.hardens.sandbox_status(request.path_params["rid"]) if b.hardens else None
        if st is None:
            return JSONResponse({"error": "unknown request"}, status_code=404)
        return JSONResponse({"request": st["id"], "state": st["state"], "results": st["results"]})

    return Starlette(routes=[
        Route("/healthz", healthz),
        Route("/v1/onboard", onboard, methods=["POST"]),
        Route("/v1/onboard/{rid}", onboard_status),
        Route("/v1/credential", credential, methods=["POST"]),
        Route("/v1/notify", notify, methods=["POST"]),
        Route("/v1/status", status),
        Route("/c/v1/pending", pending),
    ])


def admin_app(b: Broker) -> Starlette:
    async def status(_: Request) -> JSONResponse:
        return JSONResponse({
            "contract": CONTRACT_VERSION,
            "stopped": bool(b.life and b.life.stopped),
            "policy_invalid": b.life.invalid[0] if b.life and b.life.invalid else None,
            "audit": dict(zip(("records", "last"), b.audit.head, strict=True)),
            "operators": b.keys.users if b.keys else [],
            "standing": b.standing.repos() if b.standing else [],
            "installations": b.standing.installed.selection if b.standing else {},
            "app_warnings": b.watch.lines() if b.watch else [],
            "implied": {"read": b.policy().read.implied, "write": b.policy().write.implied},
            "push": {"enabled": b.pushes is not None, "onboard": b.hardens is not None,
                     "tokens": b.pushes.status() if b.pushes else []},
            "grants": [
                {"id": r.id, "repo": r.repo, "level": r.level, "ends": r.grant_ends}
                for r in b.store.active()
            ],
        })

    async def protection(repo: str, pol) -> str:
        """Tokens cannot be limited to a branch, so protection on the default branch is the backstop."""
        if not b.app or b.life and b.life.stopped:
            return "unknown: no GitHub access right now"
        if not any(pol.decide(repo, lv).allowed for lv in ("standing", "read", "write")):
            return "unknown: repo is not in policy"
        try:
            inst = await b.app.installation_for_repo(repo)
            tok = await b.app.installation_token(inst, [repo.split("/", 1)[1]], READ_PERMS)
        except GitHubError as e:
            return f"unknown: {e}"
        try:
            branch, protected = await b.app.default_branch_protection(tok, repo)
        except GitHubError as e:
            return f"unknown: {e}"
        finally:
            await b.app.revoke(tok)
        return f"{branch} is protected" if protected else f"{branch} is NOT protected"

    async def check(request: Request) -> JSONResponse:
        repo = _valid_repo(request.query_params.get("repo", ""))
        if repo is None:
            return _bad("repo must be owner/name")
        pol = b.policy()
        return JSONResponse({
            "repo": repo,
            "standing": pol.decide(repo, "standing").reason,
            "read": pol.decide(repo, "read").reason,
            "write": pol.decide(repo, "write").reason,
            "allowed": {lv: pol.decide(repo, lv).allowed for lv in ("standing", "read", "write")},
            "protection": await protection(repo, pol),
            "push": await b.pushes.explain(repo) if b.pushes else "off (no Pusher App configured)",
            "limits": b.grants.usage() if b.grants else {},
            "standing_token": bool(b.standing and b.standing.token_for(repo)),
            "active": [{"id": r.id, "level": r.level} for r in b.store.active(repo)],
        })

    async def grant(request: Request) -> JSONResponse:
        d = await _body(request)
        repo = _valid_repo(d.get("repo")) if d is not None else None
        ttl = d.get("ttl") if d is not None else None
        if d is None or repo is None or not (ttl is None or isinstance(ttl, str)):
            return _bad("body must be JSON with repo (owner/name) and an optional string ttl")
        if b.life and b.life.stopped:
            return JSONResponse({"error": "emergency stop is active; run resume first"}, status_code=409)
        level = d.get("level")
        if level == "write" and b.writes is None:
            return JSONResponse({"error": "write grants are not configured (no writer App)"}, status_code=501)
        if level not in ("read", "write") or b.grants is None:
            return JSONResponse({"error": "level must be read or write"}, status_code=400)
        try:
            if level == "write":
                r, dc = await _need(b.writes, "a writer App").begin(repo, ttl or None, "operator")
                return JSONResponse({"id": r.id, "repo": r.repo, "ttl": r.ttl, "user_code": dc.user_code,
                                     "verification_uri": dc.verification_uri,
                                     "expires_in": min(dc.expires_in, APPROVAL_WINDOW)})
            r = await b.grants.grant_read(repo, ttl or None, "operator")
        except ValueError as e:  # an unparseable ttl
            return _bad(str(e))
        except PermissionError as e:
            return JSONResponse({"error": str(e)}, status_code=403)
        except TransitionError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        except GitHubError as e:
            return JSONResponse({"error": str(e)}, status_code=502)
        return JSONResponse({"id": r.id, "repo": r.repo, "ttl": r.ttl, "ends": r.grant_ends})

    async def grant_status(request: Request) -> JSONResponse:
        try:
            return JSONResponse(_need(b.writes, "a writer App").status(request.path_params["rid"]))
        except TransitionError:
            return JSONResponse({"error": "unknown request"}, status_code=404)

    async def revoke(request: Request) -> JSONResponse:
        d = await _body(request)
        repo = _valid_repo(d.get("repo")) if d else None
        level = d.get("level") if d else None
        if repo is None or level not in (None, "", "read", "write"):
            return _bad("body must be JSON with repo (owner/name) and level read, write or empty")
        return JSONResponse({"revoked": await _revoke(b, repo, level or None)})

    async def harden_list(_: Request) -> JSONResponse:
        p = _need(b.pushes, "a Pusher App")
        try:
            repos = (await p.installed_repos())[:100]
            return JSONResponse({"repos": [{"repo": r, "state": await p.explain(r)} for r in repos]})
        except GitHubError as e:
            return JSONResponse({"error": str(e)}, status_code=502)

    async def harden(request: Request) -> JSONResponse:
        d = await _body(request)
        raw = d.get("repos") if d is not None else None
        checked = [_valid_repo(x) for x in raw] if isinstance(raw, list) and 1 <= len(raw) <= MAX_REPOS else []
        repos = [r for r in checked if r]
        token = d.get("token") if d is not None else None
        if d is None or not repos or len(repos) != len(checked) or not isinstance(d.get("apply", False), bool) \
                or not (token is None or (isinstance(token, str) and _TOKEN.fullmatch(token))):
            return _bad(f"body must be JSON with repos (1 to {MAX_REPOS} owner/name), an optional boolean apply and an optional token")
        if b.hardens is None:
            return JSONResponse({"error": "onboard needs both the Admin App and the Pusher App"}, status_code=501)
        if b.life and b.life.stopped:
            return JSONResponse({"error": "emergency stop is active; run resume first"}, status_code=409)
        try:
            if not d.get("apply"):
                return JSONResponse({"repos": [await b.hardens.dry_run(r) for r in repos]})
            if token:  # D21: the operator's own OAuth token (gh), used for this call only; never logged
                return JSONResponse(await b.hardens.apply_token(repos, token))
            rid, dc = await b.hardens.begin(repos, "operator")
        except PermissionError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        except GitHubError as e:
            return JSONResponse({"error": str(e)}, status_code=502)
        return JSONResponse({"id": rid, "repos": repos, "policy_repo": b.hardens.policy_repo, "user_code": dc.user_code,
                             "verification_uri": dc.verification_uri, "expires_in": min(dc.expires_in, APPROVAL_WINDOW)})

    async def harden_template(_: Request) -> JSONResponse:
        """The ruleset bodies `onboard` would write, from the live profile (for the manual `gh api` path)."""
        return JSONResponse({"rulesets": ruleset.build(b.policy().write.push.profile)})

    async def harden_status(request: Request) -> JSONResponse:
        st = _need(b.hardens, "the Admin App").status(request.path_params["rid"])
        return JSONResponse(st or {"error": "unknown request"}, status_code=200 if st else 404)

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
        return JSONResponse({"active": digest(life.active), "applied_at": life.applied_at,
                             "invalid": life.invalid and {"since": life.invalid[0], "why": life.invalid[1]}})

    async def stop(_: Request) -> JSONResponse:
        """Flag first so nothing more is served even if a later step fails; every step runs even if
        an earlier one fails, and the whole thing is safe to repeat."""
        life = _need(b.life, 'lifecycle')
        saved = life.set_stopped(True)
        b.audit.write("stop", caller="operator")
        errors, revoked, suspended = [] if saved else ["state-not-saved"], 0, 0
        try:
            revoked = await b.grants.revoke_all() if b.grants else 0
            if b.grants and b.grants.pending():
                errors.append("read-token-revoke-pending")
        except GitHubError as e:
            errors.append(str(e))
        try:
            if b.writes:
                revoked += await b.writes.revoke_all()
                if b.writes.outstanding():  # a revoke failed; serving is blocked, retrying is safe
                    errors.append("write-token-revoke-pending")
        except GitHubError as e:
            errors.append(str(e))
        try:
            if b.pushes:
                revoked += await b.pushes.revoke_all()
                if b.pushes.outstanding():
                    errors.append("push-token-revoke-pending")
            if b.hardens:
                await b.hardens.cancel_all()
        except GitHubError as e:
            errors.append(str(e))
        try:
            if b.standing:
                await b.standing.drop_all()
        except GitHubError as e:
            errors.append(str(e))
        try:
            done, handled = set(life.suspended), set()
            for app in (_need(b.app, 'a GitHub app'), b.pusher):  # the Pusher's installations too: its key mints write tokens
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
        if b.standing:
            try:
                await b.standing.refresh()
            except GitHubError as e:
                b.audit.write("refused", level="standing", reason=str(e))
        return JSONResponse({"stopped": False})

    return Starlette(routes=[
        Route("/admin/status", status),
        Route("/admin/stop", stop, methods=["POST"]),
        Route("/admin/resume", resume, methods=["POST"]),
        Route("/admin/policy", policy_show),
        Route("/admin/check", check),
        Route("/admin/grant", grant, methods=["POST"]),
        Route("/admin/grant/{rid}", grant_status),
        Route("/admin/revoke", revoke, methods=["POST"]),
        Route("/admin/onboard", harden, methods=["POST"]),
        Route("/admin/onboard/template", harden_template),
        Route("/admin/onboard/list", harden_list),
        Route("/admin/onboard/{rid}", harden_status),
        Route("/admin/keys/refresh", keys_refresh, methods=["POST"]),
    ])
