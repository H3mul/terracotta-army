"""Minimal GitHub App client: App JWT, installations, installation tokens, revoke."""

from __future__ import annotations

import contextlib
import itertools
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
import jwt

from terracotta_general.audit import AuditLog

API = "https://api.github.com"
WEB = "https://github.com"  # where operator SSH keys are listed
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


class GitHubError(Exception):
    """Fixed-word reasons only: nothing from GitHub's body, nothing about keys."""


@dataclass
class Token:
    value: str = field(repr=False)
    expires_at: float
    repos: frozenset[str]  # lower-case names it covers ("" set for unrestricted listing tokens)


@dataclass(frozen=True)
class Installation:
    id: int
    login: str
    suspended: bool = False
    selection: str = ""  # "all" (every repo of the account, now and later) or "selected"
    permissions: dict[str, str] = field(default_factory=dict, compare=False, hash=False)  # what the owner accepted
    org: bool = False  # the account is an organization


_PEM = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)", re.DOTALL)


def normalize_pem(text: str) -> str:
    """A PEM key whose line breaks were lost on the way in (pasted into a variable: spaces, or a literal
    backslash-n) is rewrapped; a well-formed key comes back unchanged apart from the trailing newline."""
    m = _PEM.search(text.replace("\\n", "\n"))
    if not m:
        return text
    body = "".join(m[2].split())
    return "\n".join([m[1], *(body[i:i + 64] for i in range(0, len(body), 64)), m[3]]) + "\n"


def check_key(pem: str) -> None:
    """Fail at start, not at the first mint, when the reader key cannot sign (a ValueError, no key bytes)."""
    try:
        jwt.encode({}, pem, algorithm="RS256")
    except Exception:  # noqa: BLE001 - whatever the crypto library says may quote the key; say only this
        raise ValueError("a GitHub App key is not a usable RSA private key (PEM line breaks lost?)") from None


class App:
    def __init__(
        self,
        client_id: str | Callable[[], str],  # a callable is read at every use (the policy may change it)
        private_key_pem: str,
        http: httpx.AsyncClient,
        base: str = API,
        clock: Callable[[], float] = time.time,
        audit: AuditLog | None = None,
    ):
        self._cid, self._key, self._http, self._base, self._clock = (
            client_id, private_key_pem, http, base, clock)
        self._audit, self._ops = audit, itertools.count(1)
        self.on_refused: Callable[[], None] | None = None  # told when GitHub refuses a mint or the App's own lookup

    @property
    def client_id(self) -> str:
        return self._cid() if callable(self._cid) else self._cid

    def _refused(self) -> None:
        if self.on_refused:
            self.on_refused()

    def _log(self, event: str, op: str, state: str, **fields: str | int) -> None:
        """Write-ahead: `started` is logged before the call, `done` or `failed` after."""
        if self._audit:
            self._audit.write(event, op=op, state=state, **fields)

    def _app_jwt(self) -> str:
        now = int(self._clock())
        payload = {"iat": now - 60, "exp": now + 300, "iss": self.client_id}
        return jwt.encode(payload, self._key, algorithm="RS256")

    async def _call(self, method: str, path: str, bearer: str, headers: dict[str, str] | None = None,
                    **kw) -> httpx.Response:
        try:
            return await self._http.request(
                method, self._base + path,
                headers={**HEADERS, **(headers or {}), "Authorization": f"Bearer {bearer}"}, **kw)
        except httpx.HTTPError:
            raise GitHubError("github-unreachable") from None

    def requester(self, token: Token):
        """A request function with `token` bound, for the ruleset module (no token ever leaves this class)."""
        async def request(method: str, path: str, **kw) -> httpx.Response:
            return await self._call(method, path, token.value, **kw)
        return request

    async def installations(self) -> list[Installation]:
        out, page = [], 1
        while True:
            r = await self._call("GET", f"/app/installations?per_page=100&page={page}", self._app_jwt())
            if r.status_code != 200:
                raise GitHubError("github-refused")
            items = r.json()
            out += [Installation(i["id"], i["account"]["login"], bool(i.get("suspended_at")),
                                  str(i.get("repository_selection", "")), dict(i.get("permissions") or {}),
                                  i["account"].get("type") == "Organization") for i in items]
            if len(items) < 100:
                return out
            page += 1

    async def describe(self) -> dict:
        """The App's own permissions and owner (`GET /app`). github-unauthorized: GitHub rejects the key or client id."""
        r = await self._call("GET", "/app", self._app_jwt())
        if r.status_code == 401:
            raise GitHubError("github-unauthorized")
        try:
            if r.status_code != 200:
                raise GitHubError("github-refused")
            a = r.json()
            return {"slug": a["slug"], "owner": a["owner"]["login"], "owner_type": a["owner"].get("type", ""),
                    "permissions": dict(a.get("permissions") or {})}
        except (KeyError, ValueError, TypeError, AttributeError):
            raise GitHubError("github-bad-answer") from None

    async def repo_id(self, repo: str) -> int | None:
        """A repo's numeric id, when this App is installed on it (else None)."""
        try:
            tok = await self.installation_token(await self.installation_for_repo(repo), [repo.split("/", 1)[1]],
                                                {"metadata": "read"})
        except GitHubError:
            return None
        try:
            r = await self.requester(tok)("GET", f"/repos/{repo}")
            return int(r.json()["id"]) if r.status_code == 200 else None
        except (KeyError, ValueError, TypeError):
            return None
        finally:
            with contextlib.suppress(GitHubError):
                await self.revoke(tok)

    async def installation_for_repo(self, repo: str) -> int:
        r = await self._call("GET", f"/repos/{repo}/installation", self._app_jwt())
        if r.status_code == 404:
            raise GitHubError("github-not-installed")
        if r.status_code != 200:
            self._refused()
            raise GitHubError("github-refused")
        return r.json()["id"]

    async def installation_token(
        self, installation_id: int, repositories: list[str] | None, permissions: dict[str, str]
    ) -> Token:
        if repositories is None and set(permissions) - {"metadata"}:
            # No list means every repo of the installation (129 on an "all" install): only a
            # metadata-only listing token may be minted that way.
            raise GitHubError("github-unscoped-refused")
        op = f"m{next(self._ops)}"
        what = f"{len(repositories)} repos" if repositories is not None else "listing"
        self._log("mint", op, "started", installation=installation_id, reason=what)
        try:
            token = await self._mint(installation_id, repositories, permissions)
        except GitHubError as e:
            self._log("mint", op, "failed", installation=installation_id, reason=str(e))
            raise
        self._log("mint", op, "done", installation=installation_id, reason=what)
        return token

    async def _mint(
        self, installation_id: int, repositories: list[str] | None, permissions: dict[str, str]
    ) -> Token:
        body: dict = {"permissions": permissions}
        if repositories is not None:
            body["repositories"] = repositories
        r = await self._call(
            "POST", f"/app/installations/{installation_id}/access_tokens", self._app_jwt(), json=body)
        if r.status_code != 201:
            self._refused()
            raise GitHubError("github-refused")
        a = r.json()
        try:
            expires = _parse_ts(a["expires_at"])
            token = Token(a["token"], expires, frozenset(x["name"].lower() for x in a.get("repositories", [])))
            granted = a.get("permissions", {})
            selection = a.get("repository_selection")
        except (KeyError, ValueError):
            raise GitHubError("github-bad-answer") from None
        narrow = _perms_within(granted, permissions)
        if repositories is not None:
            narrow = (narrow and selection == "selected"
                      and token.repos == frozenset(r.lower() for r in repositories))
        if not narrow:
            with contextlib.suppress(GitHubError):  # it exists at GitHub whether or not we keep it
                await self.revoke(token)
            raise GitHubError("github-token-too-broad")
        return token

    async def default_branch_protected(self, repo: str) -> bool | None:
        """Does protection or a ruleset apply to the repo's default branch? None: could not tell."""
        try:
            inst = await self.installation_for_repo(repo)
            tok = await self.installation_token(inst, [repo.split("/", 1)[1]], {"contents": "read", "metadata": "read"})
        except GitHubError:
            return None
        try:
            return (await self.default_branch_protection(tok, repo))[1]
        except GitHubError:
            return None
        finally:
            with contextlib.suppress(GitHubError):
                await self.revoke(tok)

    async def list_repos(self, token: Token) -> list[str]:
        names, page = [], 1
        while True:
            r = await self._call("GET", f"/installation/repositories?per_page=100&page={page}", token.value)
            if r.status_code != 200:
                raise GitHubError("github-refused")
            items = r.json()["repositories"]
            names += [x["name"] for x in items]
            if len(items) < 100:
                return names
            page += 1

    async def default_branch_protection(self, token: Token, repo: str) -> tuple[str, bool]:
        """(default branch name, whether branch protection or a ruleset applies to it)."""
        r = await self._call("GET", f"/repos/{repo}", token.value)
        if r.status_code != 200:
            raise GitHubError("github-refused")
        branch = r.json().get("default_branch")
        if not isinstance(branch, str):
            raise GitHubError("github-bad-answer")
        r = await self._call("GET", f"/repos/{repo}/branches/{branch}", token.value)
        if r.status_code != 200:
            raise GitHubError("github-refused")
        return branch, bool(r.json().get("protected"))

    async def set_suspended(self, installation_id: int, suspended: bool) -> None:
        """Suspending an installation makes GitHub reject its tokens and refuse new ones."""
        r = await self._call("PUT" if suspended else "DELETE",
                             f"/app/installations/{installation_id}/suspended", self._app_jwt())
        if r.status_code != 204:
            raise GitHubError("github-refused")

    async def revoke(self, token: Token) -> None:
        op = f"r{next(self._ops)}"
        self._log("revoke_token", op, "started")
        try:
            r = await self._call("DELETE", "/installation/token", token.value)
        except GitHubError as e:
            self._log("revoke_token", op, "failed", reason=str(e))
            raise
        ok = r.status_code in (204, 404)  # 404: already gone
        self._log("revoke_token", op, "done" if ok else "failed", status=r.status_code)
        if not ok:
            raise GitHubError("github-revoke-failed")


class OperatorClient:
    """Calls made with the operator's own OAuth token (`gh auth token`, D21): no App, no secret.

    The token is passed per call and never stored, logged or put in an error. Only an OAuth token
    may add a repo to an App installation, and only it sees the ruleset bypass lists.
    """

    def __init__(self, http: httpx.AsyncClient, base: str = API):
        self._http, self._base = http, base
        self.last_add = ""  # the status of the last `add_repo`, for the operator's note

    async def _send(self, method: str, url: str, headers: dict[str, str] | None = None, **kw) -> httpx.Response:
        try:
            return await self._http.request(method, url, headers={**HEADERS, **(headers or {})}, **kw)
        except httpx.HTTPError:
            raise GitHubError("github-unreachable") from None

    def requester(self, token: Token):
        """A request function with `token` bound, for the ruleset module."""
        async def request(method: str, path: str, **kw) -> httpx.Response:
            return await self._send(method, self._base + path, headers={"Authorization": f"Bearer {token.value}",
                                                                          **kw.pop("headers", {})}, **kw)
        return request

    async def login(self, user_token: str) -> str:
        """The GitHub login the token belongs to."""
        r = await self._send("GET", f"{self._base}/user", headers={"Authorization": f"Bearer {user_token}"})
        try:
            if r.status_code != 200:
                raise GitHubError("github-refused")
            return str(r.json()["login"])
        except (KeyError, ValueError, TypeError, AttributeError):
            raise GitHubError("github-bad-answer") from None

    async def repo_id(self, bearer: str, repo: str) -> int | None:
        """The numeric id of owner/name as `bearer` sees it (None if it cannot see it)."""
        try:
            r = await self._send("GET", f"{self._base}/repos/{repo}", headers={"Authorization": f"Bearer {bearer}"})
            return int(r.json()["id"]) if r.status_code == 200 else None
        except (KeyError, ValueError, TypeError, AttributeError, GitHubError):
            return None

    async def add_repo(self, user_token: str, installation_id: int, repo_id: int) -> bool:
        """Add a repo to an App installation with the operator's own authority (they need admin on the repo)."""
        self.last_add = "no response"
        try:
            r = await self._send("PUT", f"{self._base}/user/installations/{installation_id}/repositories/{repo_id}",
                                 headers={"Authorization": f"Bearer {user_token}"})
        except GitHubError:
            return False
        self.last_add = f"HTTP {r.status_code}"  # the status only: GitHub's body is never copied out
        return r.status_code in (204, 304)


_RANK = {"read": 1, "write": 2, "admin": 3}
_IMPLICIT = {"metadata": "read"}  # GitHub adds this to every installation token


def _perms_within(granted: dict[str, str], requested: dict[str, str]) -> bool:
    """Every granted permission was requested (or is implicit) at no higher level."""
    allowed = {**_IMPLICIT, **requested}
    return all(
        k in allowed and _RANK.get(v, 99) <= _RANK.get(allowed[k], 0) for k, v in granted.items())


def _parse_ts(s: str) -> float:
    """GitHub writes expiry as `...T..Z`, `...T...-07:00` or `YYYY-MM-DD HH:MM:SS UTC`, by endpoint."""
    s = s.strip().removesuffix(" UTC").replace(" ", "T")
    d = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=UTC)
    return d.timestamp()
