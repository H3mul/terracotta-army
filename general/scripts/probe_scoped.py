"""Dev probe: run the real device flow and the scoped-token exchange, print the SHAPE of GitHub's
answers (status, key names, expiry format; never token values), then revoke the user token.

  .env (repo root, gitignored):  WRITER_CLIENT_ID=Iv...   WRITER_SECRET=...
  general/.venv/bin/python general/scripts/probe_scoped.py h3mul/ta-policy [contents,pull_requests]
"""
import asyncio
import pathlib
import sys

import httpx

env = dict(l.split("=", 1) for l in pathlib.Path(__file__).parents[2].joinpath(".env").read_text().splitlines()
           if "=" in l and not l.startswith("#"))
CID, SECRET = env["WRITER_CLIENT_ID"].strip(), env["WRITER_SECRET"].strip().strip("'\"")
owner, repo = sys.argv[1].split("/")
perms = {p: "write" for p in (sys.argv[2] if len(sys.argv) > 2 else "contents").split(",")}
H = {"Accept": "application/json", "User-Agent": "ta-probe"}


def shape(o, d=0):
    if isinstance(o, dict):
        return {k: shape(v, d + 1) if k in ("installation", "permissions") else type(v).__name__ for k, v in o.items()}
    return type(o).__name__


async def main():
    async with httpx.AsyncClient(timeout=15, headers=H) as c:
        r = await c.post("https://github.com/login/device/code", data={"client_id": CID})
        dc = r.json(); print("device/code", r.status_code, sorted(dc))
        print(f"\n>>> open {dc['verification_uri']} and enter {dc['user_code']}\n")
        while True:
            await asyncio.sleep(int(dc["interval"]))
            a = (await c.post("https://github.com/login/oauth/access_token", data={
                "client_id": CID, "device_code": dc["device_code"],
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code"})).json()
            if "access_token" in a: break
            if a.get("error") not in ("authorization_pending", "slow_down"): sys.exit(f"device flow: {a.get('error')}")
        user = a["access_token"]; print("access_token answer keys", sorted(a))
        try:
            r = await c.post(f"https://api.github.com/applications/{CID}/token/scoped", auth=(CID, SECRET),
                json={"access_token": user, "target": owner, "repositories": [repo], "permissions": perms})
            j = r.json(); print("token/scoped", r.status_code)
            print("top-level:", {k: type(v).__name__ for k, v in j.items()})
            print("shape:", shape(j)); print("expires_at:", repr(j.get("expires_at")))
            if r.status_code != 200: print("message:", j.get("message"))
            if j.get("token"):
                await c.request("DELETE", f"https://api.github.com/applications/{CID}/token", auth=(CID, SECRET),
                                json={"access_token": j["token"]})
        finally:
            r = await c.request("DELETE", f"https://api.github.com/applications/{CID}/token", auth=(CID, SECRET),
                                json={"access_token": user}); print("revoked user token", r.status_code)

asyncio.run(main())
