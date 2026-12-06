"""A small fake of the GitHub App API, for unit and integration tests."""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def new_keypair() -> tuple[str, str]:
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()
    pub = k.public_key().public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return priv, pub


AID = 1000  # the Admin App's installation ids are the shared ones plus this


class FakeGitHub:
    """installations: {id: (login, [repo names])}. `broaden` makes token answers lie (too broad)."""

    def __init__(self, public_key: str, installations: dict[int, tuple[str, list[str]]],
                 clock=time.time):
        self.pub, self.inst, self.clock = public_key, installations, clock
        self.tokens: dict[str, dict] = {}  # token -> {inst, repos, perms, revoked}
        self.broaden = False
        self.revoke_status: int | None = None  # make installation-token revokes answer this status
        self.suspended: set[int] = set()
        self.protected: set[str] = set()  # 'owner/repo' whose default branch is protected
        self.calls: list[str] = []
        self.client_id = "Iv-test"
        # writer App (device flow and user tokens); the same client id serves both Apps here
        self.writer_secret = "writer-secret"
        self.writer_perms = {"contents": "write", "pull_requests": "write", "administration": "write"}  # the Admin App's ceiling
        self.devices: dict[str, dict] = {}  # device_code -> {user_code, state}
        self.users: dict[str, dict] = {}  # parent user tokens
        self.app_perms: dict[str, str] | None = None  # served by GET /app; None: that route answers 404
        self.inst_perms: dict[int, dict[str, str]] = {}  # what each installation accepted (default: the App's)
        self.check_runs: dict[str, list[dict]] = {}  # repo -> check runs served for any commit
        self.commit_statuses: dict[str, list[dict]] = {}
        self.logs: dict[str, str] = {}  # job id -> log text
        self.pulls: list[dict] = []  # pull requests opened through the API
        self.device_interval = 5  # seconds the device endpoint tells clients to wait
        self.slow_downs = 0  # next N polls answer slow_down
        self.ssh_keys: dict[str, list[str]] = {}  # login -> public key lines served at /<login>.keys
        self.approver = "octo"  # the GitHub login that finishes a device code
        self.writer_inst: set[int] | None = None  # installations of the writer App (None: the same as the reader's)
        self.broaden_scoped = False  # scoped answers claim more permissions than asked
        self.rulesets: dict[str, list[dict]] = {}  # 'owner/repo' -> full ruleset bodies (id added on create)
        self.workflows: dict[str, dict[str, str]] = {}  # 'owner/repo' -> {file name: text}
        self.branches: dict[str, list[str]] = {}  # 'owner/repo' -> branch names (default: main)
        self.ruleset_status: int | None = None  # make ruleset reads answer this status
        self.hidden: dict[str, set[str]] = {"admin": set(), "pusher": set()}  # 'owner/repo' an App is not installed on yet
        self.selection: dict[int, str] = {}  # installation id -> 'all' (default 'selected')
        self.put_status: int | None = None  # make installation PUTs answer this status
        self.puts: list[tuple[str, str]] = []  # ('admin'|'pusher', 'owner/repo') in order
        self.files: dict[str, dict[str, str]] = {}  # 'owner/repo' -> {path: text} on the default branch
        self.commits: list[dict] = []  # file writes through the contents API
        self.new_refs: list[tuple[str, str]] = []  # (repo, ref) created
        self.hide_bypass = False  # ruleset detail omits bypass_actors, as for a token that may not see them

    def repo_id(self, full: str) -> int:
        return 5000 + sum(map(ord, full.lower()))

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def _app(self, req) -> bool:
        tok = req.headers["authorization"].split(" ", 1)[1]
        try:
            jwt.decode(tok, self.pub, algorithms=["RS256"], issuer=self.client_id)
            return True
        except jwt.PyJWTError:
            return False

    def _bearer(self, req) -> dict | None:
        bearer = req.headers["authorization"].split(" ", 1)[1]
        u = self.users.get(bearer)
        if u and u.get("oauth") and not u["revoked"]:  # an operator's own OAuth token (gh): not narrowable, sees everything
            return {"repos": {n for _l, ns in self.inst.values() for n in ns}, "inst": 0, "revoked": False,
                    "perms": {"administration": "write", "contents": "write", "pull_requests": "write", "metadata": "read"}}
        t = self.tokens.get(bearer)
        return t if t and not t["revoked"] and t["inst"] not in self.suspended else None

    def approve(self, how: str = "approved") -> None:
        """What the operator does on the phone for the newest device code."""
        list(self.devices.values())[-1]["state"] = how

    def _basic_ok(self, req) -> bool:
        h = req.headers.get("authorization", "")
        want = base64.b64encode(f"{self.client_id}:{self.writer_secret}".encode()).decode()
        return h == f"Basic {want}"

    def _writer(self, req: httpx.Request, path: str) -> httpx.Response | None:
        now = self.clock()
        iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
        if path == "/login/device/code":
            form = parse_qs(req.content.decode())
            if form.get("client_id") != [self.client_id]:
                return httpx.Response(200, json={"error": "incorrect_client_credentials"})
            code = "dev-" + secrets.token_hex(8)
            self.devices[code] = {"user_code": "ABCD-1234", "state": "pending"}
            return httpx.Response(200, json={"device_code": code, "user_code": "ABCD-1234",
                                             "verification_uri": "https://github.com/login/device",
                                             "expires_in": 899, "interval": self.device_interval})
        if path == "/login/oauth/access_token":
            form = parse_qs(req.content.decode())
            d = self.devices.get(form.get("device_code", [""])[0])
            if form.get("grant_type") != ["urn:ietf:params:oauth:grant-type:device_code"]:
                return httpx.Response(200, json={"error": "incorrect_client_credentials"})
            if d is None:
                return httpx.Response(200, json={"error": "incorrect_device_code"})
            if self.slow_downs:
                self.slow_downs -= 1
                return httpx.Response(200, json={"error": "slow_down", "interval": 10})
            if d["state"] != "approved":
                err = {"pending": "authorization_pending", "denied": "access_denied",
                       "expired": "expired_token"}[d["state"]]
                return httpx.Response(200, json={"error": err})
            tok = "ghu_" + secrets.token_hex(20)
            self.users[tok] = {"revoked": False, "login": self.approver}
            return httpx.Response(200, json={
                "access_token": tok, "expires_in": 28800, "token_type": "bearer", "scope": "",
                "refresh_token": "ghr_" + secrets.token_hex(30), "refresh_token_expires_in": 15638400})
        if path == "/user" and req.method == "GET":
            u = self.users.get(req.headers.get("authorization", "").removeprefix("Bearer "))
            if not u or u["revoked"]:
                return httpx.Response(401)
            return httpx.Response(200, json={"login": u["login"]})
        if path == "/user/installations" and req.method == "GET":
            u = self.users.get(req.headers.get("authorization", "").removeprefix("Bearer "))
            if not u or u["revoked"]:
                return httpx.Response(401)
            wi = [i for i in self.inst if self.writer_inst is None or i in self.writer_inst]
            return httpx.Response(200, json={"total_count": len(wi), "installations": [
                {"id": i + AID, "account": {"login": self.inst[i][0]},
                 "repository_selection": self.selection.get(i, "selected")} for i in wi]})
        m = re.fullmatch(r"/user/installations/(\d+)/repositories/(\d+)", path)
        if m and req.method == "PUT":
            u = self.users.get(req.headers.get("authorization", "").removeprefix("Bearer "))
            if not u or u["revoked"]:
                return httpx.Response(401)
            if self.put_status:
                return httpx.Response(self.put_status)
            app, iid = ("admin", int(m[1]) - AID) if int(m[1]) >= AID else ("pusher", int(m[1]))
            repo = next((f"{self.inst[iid][0]}/{n}".lower() for n in self.inst.get(iid, ("", []))[1]
                         if self.repo_id(f"{self.inst[iid][0]}/{n}") == int(m[2])), None)
            if repo is None:
                return httpx.Response(404)
            self.hidden[app].discard(repo)
            self.puts.append((app, repo))
            return httpx.Response(204)
        m = re.fullmatch(r"/user/installations/(\d+)/repositories", path)
        if m and req.method == "GET":
            wid = int(m.group(1)) - AID
            if wid not in self.inst or (self.writer_inst is not None and wid not in self.writer_inst):
                return httpx.Response(404)
            login, names = self.inst[wid][0], self.inst[wid][1]
            return httpx.Response(200, json={"repositories": [{"full_name": f"{login}/{n}"} for n in names
                                                               if f"{login}/{n}".lower() not in self.hidden["admin"]]})
        if path == f"/applications/{self.client_id}/token/scoped" and req.method == "POST":
            if not self._basic_ok(req):
                return httpx.Response(404)
            body = json.loads(req.content)
            parent = self.users.get(body.get("access_token"))
            if not parent or parent["revoked"]:
                return httpx.Response(401)
            iid = next((i for i, v in self.inst.items() if v[0].lower() == body.get("target", "").lower()), None)
            perms = body.get("permissions", {})
            if iid is None or set(perms) - set(self.writer_perms):
                return httpx.Response(403)
            repos = body.get("repositories")  # absent means the whole installation, like GitHub
            login = self.inst[iid][0]
            visible = [r for r in self.inst[iid][1] if f"{login}/{r}".lower() not in self.hidden["admin"]]
            granted = visible if repos is None else [r for r in repos if r in visible]
            if not granted:
                return httpx.Response(403)
            tok = "ghu_" + secrets.token_hex(20)
            self.tokens[tok] = {"inst": iid, "repos": granted, "perms": perms, "revoked": False}
            shown = {**perms, "administration": "write", "contents": "write"} if self.broaden_scoped else perms
            return httpx.Response(200, json={"token": tok, "expires_at": iso(now + 8 * 3600),
                                             "installation": {"permissions": shown}})
        if path == f"/applications/{self.client_id}/token" and req.method == "DELETE":
            if not self._basic_ok(req):
                return httpx.Response(404)
            tok = json.loads(req.content).get("access_token")
            t = self.tokens.get(tok) or self.users.get(tok)
            if not t or t["revoked"]:
                return httpx.Response(404)
            t["revoked"] = True
            return httpx.Response(204)
        return None

    def _repo_extras(self, req: httpx.Request, repo: str, what: str, rid: str | None) -> httpx.Response:
        t = self._bearer(req)
        if not t or repo.split("/")[1] not in t["repos"]:
            return httpx.Response(404)
        if what == "branches":
            return httpx.Response(200, json=[{"name": n} for n in self.branches.get(repo, ["main"])])
        if what.startswith("contents"):
            files = self.workflows.get(repo)
            if files is None:
                return httpx.Response(404)
            name = what.rsplit("/", 1)[1] if what.count("/") > 2 else None
            if name is None:
                return httpx.Response(200, json=[{"name": n, "type": "file"} for n in files])
            return httpx.Response(200, text=files[name]) if name in files else httpx.Response(404)
        if self.ruleset_status and req.method == "GET":
            return httpx.Response(self.ruleset_status)
        have = self.rulesets.setdefault(repo, [])
        if req.method == "GET" and rid is None:
            return httpx.Response(200, json=[{"id": r["id"], "name": r["name"]} for r in have])
        if req.method == "GET":
            r = next((x for x in have if str(x["id"]) == rid), None)
            if r is None:
                return httpx.Response(404)
            return httpx.Response(200, json={k: v for k, v in r.items() if not (self.hide_bypass and k == "bypass_actors")})
        if t["perms"].get("administration") != "write":
            return httpx.Response(403)
        body = json.loads(req.content)
        if req.method == "POST":
            body["id"] = max([r["id"] for r in have], default=100) + 1
            have.append(body)
            return httpx.Response(201, json=body)
        i = next((n for n, x in enumerate(have) if str(x["id"]) == rid), None)
        if i is None:
            return httpx.Response(404)
        have[i] = {**body, "id": have[i]["id"]}
        return httpx.Response(200, json=have[i])

    def handle(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        self.calls.append(f"{req.method} {path}")
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)/(?:contents/(.+)|git/ref/heads/(.+)|git/refs)", path)
        if m and not (m[2] or "").startswith(".github/workflows"):
            t = self._bearer(req)
            repo = m[1].lower()
            if not t or m[1].split("/")[1] not in t["repos"] or t["perms"].get("contents") != "write":
                return httpx.Response(404)
            if m[3]:
                return httpx.Response(200, json={"object": {"sha": "b" * 40}})
            if m[2] is None:
                body = json.loads(req.content)
                self.new_refs.append((repo, body["ref"]))
                return httpx.Response(201, json={"ref": body["ref"]})
            text = self.files.get(repo, {}).get(m[2])
            if req.method == "GET":
                if text is None:
                    return httpx.Response(404)
                return httpx.Response(200, json={"sha": "f" * 40, "content": base64.b64encode(text.encode()).decode()})
            body = json.loads(req.content)
            self.commits.append({"repo": repo, "path": m[2], "branch": body["branch"],
                                 "text": base64.b64decode(body["content"]).decode(), "sha": body.get("sha")})
            return httpx.Response(200, json={"commit": {"sha": "c" * 40}})
        if path.startswith("/_blob/"):  # a signed log URL: refuses a request that carries credentials, like the real store
            return httpx.Response(400) if "authorization" in req.headers else httpx.Response(200, text=self.logs.get(path[7:], ""))
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/(?:commits/[0-9a-f]{40}/(check-runs|status)|check-runs/(\d+)/annotations|actions/jobs/(\d+)/logs)", path)
        if m:
            t = self._bearer(req)
            ok = t and m[2] in t["repos"] and all(t["perms"].get(k) == "read" for k in ("checks", "actions", "statuses"))
            if not ok:
                return httpx.Response(404)
            repo = f"{m[1]}/{m[2]}".lower()
            if m[3] == "check-runs":
                return httpx.Response(200, json={"check_runs": self.check_runs.get(repo, [])})
            if m[3] == "status":
                return httpx.Response(200, json={"statuses": self.commit_statuses.get(repo, [])})
            if m[4]:
                return httpx.Response(200, json=[{"path": "app.py", "start_line": 3, "message": "assertion failed"}])
            return httpx.Response(302, headers={"Location": f"http://stub:8000/_blob/{m[5]}"})
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/pulls", path)
        if m and req.method == "POST":
            t = self._bearer(req)
            if not t or m[2] not in t["repos"] or t["perms"].get("pull_requests") != "write":
                return httpx.Response(404)
            body = json.loads(req.content)
            self.pulls.append({"repo": f"{m[1]}/{m[2]}", "head": body["head"], "base": body["base"],
                               "title": body["title"]})
            return httpx.Response(201, json={"number": len(self.pulls), "html_url": f"https://github.com/{m[1]}/{m[2]}/pull/{len(self.pulls)}"})
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/pulls/(\d+)", path)
        if m and req.method == "GET":
            t = self._bearer(req)
            n = int(m[3])
            if not t or m[2] not in t["repos"] or "pull_requests" not in t["perms"] or not 0 < n <= len(self.pulls):
                return httpx.Response(404)
            p = self.pulls[n - 1]
            return httpx.Response(200, json={"number": n, "state": p.get("state", "open"), "title": p["title"],
                                             "head": {"ref": p["head"], "repo": {"full_name": p["repo"]}}})
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)/(rulesets|contents/\.github/workflows(?:/[^/]+)?|branches)(?:/(\d+))?", path)
        if m:
            return self._repo_extras(req, m[1].lower(), m[2], m[3])
        m = re.fullmatch(r"/([^/]+)\.keys", path)
        if m:
            if m[1] not in self.ssh_keys:
                return httpx.Response(404)
            return httpx.Response(200, text="\n".join(self.ssh_keys[m[1]]) + "\n")
        mine = self._writer(req, path)
        if mine is not None:
            return mine
        if path == "/app":
            if not self._app(req):
                return httpx.Response(401)
            if self.app_perms is None:  # not modelled: the broker draws no conclusion
                return httpx.Response(404)
            return httpx.Response(200, json={"slug": "ta-app", "owner": {"login": "octo", "type": "User"}, "permissions": self.app_perms})
        if path == "/app/installations":
            if not self._app(req):
                return httpx.Response(401)
            return httpx.Response(200, json=[{"id": i, "account": {"login": v[0], "type": "User"}, "suspended_at": "t" if i in self.suspended else None,
                                              "permissions": self.inst_perms.get(i, self.app_perms or {})}
                                            for i, v in self.inst.items()])
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/installation", path)
        if m:
            if not self._app(req):
                return httpx.Response(401)
            for i, (login, repos) in self.inst.items():
                if login.lower() == m[1].lower() and m[2] in repos and f"{m[1]}/{m[2]}".lower() not in self.hidden["pusher"]:
                    return httpx.Response(200, json={"id": i})
            return httpx.Response(404)
        m = re.fullmatch(r"/app/installations/(\d+)/suspended", path)
        if m:
            if not self._app(req) or int(m[1]) not in self.inst:
                return httpx.Response(401)
            (self.suspended.add if req.method == "PUT" else self.suspended.discard)(int(m[1]))
            return httpx.Response(204)
        m = re.fullmatch(r"/app/installations/(\d+)/access_tokens", path)
        if m:
            if not self._app(req):
                return httpx.Response(401)
            iid = int(m[1])
            if iid not in self.inst:
                return httpx.Response(404)
            if iid in self.suspended:
                return httpx.Response(403)
            body = json.loads(req.content)
            all_repos = [r for r in self.inst[iid][1] if f"{self.inst[iid][0]}/{r}".lower() not in self.hidden["pusher"]]
            repos = body.get("repositories")
            granted = all_repos if repos is None else [r for r in repos if r in all_repos]
            if repos is not None and len(granted) != len(repos):
                return httpx.Response(422)
            tok = "ghs_" + secrets.token_hex(20)
            self.tokens[tok] = {"inst": iid, "repos": granted, "perms": body["permissions"], "revoked": False}
            shown = all_repos if self.broaden else granted
            ans = {"token": tok, "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock() + 3600)),
                   "permissions": dict(body["permissions"]), "repository_selection": "selected" if repos is not None else "all"}
            if repos is not None:
                ans["repositories"] = [{"name": r, "full_name": f"{self.inst[iid][0]}/{r}"} for r in shown]
            if self.broaden:
                ans["permissions"]["administration"] = "write"
            return httpx.Response(201, json=ans)
        m = re.fullmatch(r"/repos/([^/]+/[^/]+?)(?:/branches/main)?", path)
        if m and not path.endswith("/installation"):
            bearer = req.headers.get("authorization", "").removeprefix("Bearer ")
            u = self.users.get(bearer)
            if u and not u["revoked"] and not path.endswith("/branches/main"):  # a parent user token sees what the Admin App covers
                if m[1].lower() in self.hidden["admin"] or not any(
                        m[1].lower() == f"{lg}/{n}".lower() for lg, ns in self.inst.values() for n in ns):
                    return httpx.Response(404)
                return httpx.Response(200, json={"id": self.repo_id(m[1]), "default_branch": "main"})
            t = self._bearer(req)
            if not t or m[1].split("/")[1] not in t["repos"] or not ({"contents", "metadata", "administration"} & set(t["perms"])):
                return httpx.Response(404)
            if not path.endswith("/branches/main") and "contents" not in t["perms"]:
                return httpx.Response(200, json={"id": self.repo_id(m[1]), "default_branch": "main"})
            if path.endswith("/branches/main"):
                return httpx.Response(200, json={"name": "main", "protected": m[1] in self.protected})
            return httpx.Response(200, json={"id": self.repo_id(m[1]), "default_branch": "main"})
        if path == "/installation/repositories":
            t = self._bearer(req)
            if not t:
                return httpx.Response(401)
            return httpx.Response(200, json={"repositories": [{"name": r} for r in self.inst[t["inst"]][1]]})
        if path == "/installation/token" and req.method == "DELETE":
            if self.revoke_status:
                return httpx.Response(self.revoke_status)
            t = self._bearer(req)
            if not t:
                return httpx.Response(401)
            t["revoked"] = True
            return httpx.Response(204)
        return httpx.Response(404)
