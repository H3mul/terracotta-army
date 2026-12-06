"""The operator CLI: thin commands over the daemon's admin socket (reached over SSH)."""

import json
import os
import sys
import time
from pathlib import Path
from typing import Annotated

import httpx
import typer
import yaml

from terracotta_general.audit import AuditError, unfinished, verify
from terracotta_general.lifecycle import digest
from terracotta_general.policy import Policy, parse_ttl
from terracotta_general.repo import parse_repo

app = typer.Typer(no_args_is_help=True, add_completion=False, help="terracotta-general access broker")
grant = typer.Typer(no_args_is_help=True, help="Request time-boxed repo access")
policy = typer.Typer(no_args_is_help=True, help="Show and activate policy changes")
keys = typer.Typer(no_args_is_help=True, help="Operator SSH keys from GitHub")
onboard = typer.Typer(no_args_is_help=True, help="Onboard repos for unattended agent pushes to ta/**")
app.add_typer(grant, name="grant")
app.add_typer(onboard, name="onboard")
app.add_typer(policy, name="policy")
app.add_typer(keys, name="keys")


def repo_arg(value: str) -> str:
    try:
        return parse_repo(value)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e


Repo = Annotated[str, typer.Argument(parser=repo_arg, metavar="OWNER/REPO")]
Repos = Annotated[list[str], typer.Argument(parser=repo_arg, metavar="OWNER/REPO...")]
Ttl = Annotated[str, typer.Argument(help="Duration such as 30m or 2h; policy default and cap apply")]


def admin_client() -> httpx.Client:
    sock = os.environ.get("TG_ADMIN_SOCKET", "/run/terracotta/admin.sock")
    return httpx.Client(transport=httpx.HTTPTransport(uds=sock), base_url="http://broker", timeout=30.0)


def call(method: str, path: str, **kw) -> dict:
    """Talk to the daemon; any failure is a one-line message and exit 1."""
    try:
        r = admin_client().request(method, path, **kw)
    except httpx.HTTPError as e:
        typer.echo(f"broker not reachable: {e.__class__.__name__}", err=True)
        raise typer.Exit(1) from None
    out = r.json()
    if r.status_code >= 400:
        typer.echo(f"refused ({r.status_code}): {out.get('error', out)}", err=True)
        raise typer.Exit(1)
    return out


@app.command()
def serve() -> None:
    """Run the daemon (configured by TG_* environment variables)."""
    from terracotta_general.daemon import main

    main()


@app.command()
def status() -> None:
    """Active grants and the standing read set."""
    out = call("GET", "/admin/status")
    if out.get("policy_invalid"):
        typer.echo(f"POLICY FILE INVALID since {time.strftime('%H:%M:%S', time.localtime(out['policy_invalid']))} (last good policy in force)")
    if out["stopped"]:
        typer.echo("EMERGENCY STOP ACTIVE (terracotta-general resume to lift)")
    if out.get("operators"):
        extra = out["operators"][1:]
        typer.echo(f"administrator: {out['operators'][0]}" + (f" (also operators: {', '.join(extra)})" if extra else ""))
    if "audit" in out:  # note these somewhere else: a truncated tail still verifies
        typer.echo(f"audit: {out['audit']['records']} records, last hash {out['audit']['last'][:16]}")
    imp = out.get("implied", {})
    for login, sel in sorted(out.get("installations", {}).items()):
        broad = sel == "all" and (imp.get("read") or imp.get("write"))
        typer.echo(f"reader App on {login}: {sel or 'unknown'} repositories"
                   + ("  <- WARNING: every repo of the account, now and later, counts as installed" if broad else ""))
    if imp.get("read") or imp.get("write"):
        typer.echo("implied by installation: " + ", ".join(k for k in ("read", "write") if imp.get(k)))
    for w in out.get("app_warnings", []):
        typer.echo(f"APP SETUP: {w}")
    push = out.get("push", {})
    if push.get("enabled"):
        typer.echo(f"push tier: on ({len(push['tokens'])} live token(s)); onboard: local gh (scripts/onboard.sh)")
        for t in push["tokens"]:
            typer.echo(f"  {t['repo']}  {max(0, int(t['expires'] - time.time())) // 60}m left")
    else:
        typer.echo("push tier: off")
    typer.echo(f"standing read: {len(out['standing'])} repos")
    for r in out["standing"]:
        typer.echo(f"  {r}")
    typer.echo(f"active grants: {len(out['grants'])}")
    for g in out["grants"]:
        left = max(0, int(g["ends"] - time.time()))
        typer.echo(f"  {g['id']}  {g['level']:5}  {g['repo']}  {left // 60}m left")


@grant.command("read")
def grant_read(repo: Repo, ttl: Ttl = "") -> None:
    """Read a private repo outside the standing allowlist."""
    if ttl:
        try:
            parse_ttl(ttl)
        except ValueError as e:
            raise typer.BadParameter(str(e)) from e
    out = call("POST", "/admin/grant", json={"repo": repo, "level": "read", "ttl": ttl})
    typer.echo(f"granted read on {out['repo']} for {out['ttl'] // 60}m (request {out['id']})")


EXIT_DENIED, EXIT_EXPIRED = 3, 4
POLL = 2.0  # seconds between asking the daemon whether the phone approved


def write_flow(repo: str, ttl: str) -> None:
    """Start the device flow, show the code, wait for the daemon to report. Exits 0, 3 (denied), 4 (expired)."""
    out = call("POST", "/admin/grant", json={"repo": repo, "level": "write", "ttl": ttl})
    typer.echo(f"On your phone open {out['verification_uri']} and enter {out['user_code']}")
    typer.echo(f"(check that GitHub names the writer App; waiting up to {out['expires_in'] // 60} min)")
    end = time.time() + out["expires_in"] + 15
    while time.time() < end:
        st = call("GET", f"/admin/grant/{out['id']}")
        if st["state"] == "approved":
            typer.echo(f"granted write on {st['repo']} for {st['ttl'] // 60}m (request {st['id']})")
            return
        if st["state"] != "pending":
            why = st["reason"] or st["state"]
            typer.echo(f"not granted: {why}", err=True)
            raise typer.Exit({"device-denied": EXIT_DENIED, "device-expired": EXIT_EXPIRED}.get(why, 1))
        time.sleep(POLL)
    typer.echo("not granted: timed out waiting for the daemon", err=True)
    raise typer.Exit(EXIT_EXPIRED)


@grant.command("write")
def grant_write(repo: Repo, ttl: Ttl = "") -> None:
    """Device flow on your phone, then a write token for this one repo."""
    if ttl:
        try:
            parse_ttl(ttl)
        except ValueError as e:
            raise typer.BadParameter(str(e)) from e
    write_flow(repo, ttl)


@onboard.command("list")
def harden_list() -> None:
    """Every repo the Pusher App is installed on, and whether it is confined."""
    for r in call("GET", "/admin/onboard/list")["repos"]:
        typer.echo(f"{r['repo']:40} {r['state']}")


@onboard.command("check")
def harden_check(repos: Repos) -> None:
    """Dry run: what `onboard apply` would change for these repos (no login)."""
    for out in call("POST", "/admin/onboard", json={"repos": repos, "apply": False})["repos"]:
        repo = out["repo"]
        typer.echo(f"{repo}: {'push-eligible by policy' if out['eligible'] else 'NOT yet in write.push.allow: ' + out['why']}")
        typer.echo(f"  rulesets now: {', '.join(out['have']) or 'none'}; apply writes: {', '.join(out['will_write'])}")
        typer.echo("  confined: " + ("yes" if out["confined"] is None else f"no, {out['confined']}"))
        typer.echo("  Apps: " + (f"apply adds the Admin App if missing, and the Pusher App once confined "
                                 f"({'Pusher already installed' if out['pusher_installed'] else 'Pusher not installed yet'})"
                                 if out["auto_install"] else "auto_install is off: install the Admin and Pusher Apps yourself"))
        if out["branches"]:
            typer.echo(f"  branches that become admin-only: {', '.join(out['branches'][:20])}")
        for f in out["ci"]:
            typer.echo(f"  CI exposure: {f}" + ("  (accepted by policy)" if out["ci_accepted"] else ""))
        if out["ci"] and not out["ci_accepted"]:
            typer.echo("    onboard cannot fix this: add `branches-ignore: ['ta/**']` to those workflows, or accept it in ta-policy")


@onboard.command("apply")
def harden_apply(repos: Repos, token_stdin: bool = typer.Option(False, "--token-stdin", help="read your own GitHub OAuth token (gh auth token) from stdin")) -> None:
    """Onboard repos for unattended agent pushes: one phone login for the whole list, or your own token on stdin."""
    if token_stdin:
        res = call("POST", "/admin/onboard", json={"repos": repos, "apply": True, "token": sys.stdin.read().strip()})
        for r, text in res["results"].items():
            typer.echo(f"  {r}: {text}")
        typer.echo(("done: " if res["state"] == "done" else "not onboarded: ") + res["reason"], err=res["state"] != "done")
        raise typer.Exit(0 if res["state"] == "done" and all(t.startswith("hardened") for t in res["results"].values()) else 1)
    out = call("POST", "/admin/onboard", json={"repos": repos, "apply": True})
    typer.echo(f"Onboarding {len(out['repos'])} repo(s) for unattended agent pushes to ta/**:")
    for r in out["repos"]:
        typer.echo(f"  - {r}")
    typer.echo("Approving the login lets the broker, for each repo:")
    typer.echo("  - install the Admin App (and, once the rulesets are confined, the Pusher App) on it if missing")
    typer.echo("  - write the rulesets ta-confinement and ta-confinement-tags: agents may then push only ta/**;")
    typer.echo("    main, tags and every other branch stay admin-only")
    pr = out.get("policy_repo")
    typer.echo(f"and once: open ONE pull request on {pr} adding them to write.push.allow (merging it turns pushes on)" if pr
               else "(no policy repo is configured, so no policy PR: add the repos to write.push.allow yourself)")
    typer.echo(f"On your phone open {out['verification_uri']} and enter {out['user_code']}")
    typer.echo(f"(check that GitHub names the Admin App; waiting up to {out['expires_in'] // 60} min)")
    end = time.time() + out["expires_in"] + 15
    while time.time() < end:
        st = call("GET", f"/admin/onboard/{out['id']}")
        if st["state"] != "pending":
            for r, text in st["results"].items():
                typer.echo(f"  {r}: {text}")
            typer.echo(("done: " if st["state"] == "done" else "not onboarded: ") + st["reason"], err=st["state"] != "done")
            good = st["state"] == "done" and all(t.startswith("hardened") for t in st["results"].values())
            raise typer.Exit(0 if good else 1)
        time.sleep(POLL)
    typer.echo("not onboarded: timed out waiting for the daemon", err=True)
    raise typer.Exit(EXIT_EXPIRED)


@onboard.command("template")
def harden_template() -> None:
    """The ruleset JSON `onboard` writes, from the live policy profile (for scripts/onboard.sh)."""
    typer.echo(json.dumps(call("GET", "/admin/onboard/template")["rulesets"], indent=2))


@app.command()
def revoke(repo: Repo, level: str = typer.Argument("", help="read or write; empty = both")) -> None:
    """Revoke grants now."""
    out = call("POST", "/admin/revoke", json={"repo": repo, "level": level})
    typer.echo(f"revoked {out['revoked']} grant(s) on {repo}")


@app.command()
def check(repo: Repo) -> None:
    """Why this repo is allowed or denied."""
    out = call("GET", "/admin/check", params={"repo": repo})
    for k in ("standing", "read", "write"):
        typer.echo(f"{k:9} {out[k]}")
    typer.echo(f"protection {out['protection']}")
    typer.echo(f"push      {out.get('push', 'off')}")
    for k, v in out.get("limits", {}).items():
        typer.echo(f"ad hoc {k}: {v}")
    typer.echo(f"standing token held: {out['standing_token']}")
    for a in out["active"]:
        typer.echo(f"active grant: {a['id']} ({a['level']})")


@app.command()
def setup(repo: Repo, write: bool = False) -> None:
    """Grant what is needed, then print the sandbox clone command."""
    out = call("GET", "/admin/check", params={"repo": repo})
    ok, active = out["allowed"], {a["level"] for a in out["active"]}
    if ok["standing"]:
        typer.echo(f"read: {repo} is on the standing allowlist")
    elif "read" in active:
        typer.echo(f"read: {repo} already has an active read grant")
    elif ok["read"]:
        r = call("POST", "/admin/grant", json={"repo": repo, "level": "read", "ttl": ""})
        typer.echo(f"read: granted for {r['ttl'] // 60}m (request {r['id']})")
    else:
        typer.echo(f"not readable: {out['read']}", err=True)
        raise typer.Exit(1)
    if write:
        if "write" in active:
            typer.echo(f"write: {repo} already has an active write grant")
        elif ok["write"]:
            write_flow(repo, "")
        else:
            typer.echo(f"write refused: {out['write']}", err=True)
            raise typer.Exit(1)
    typer.echo(f"\nin the sandbox: ws clone {repo}")


@app.command()
def log(
    since: str = "1h",
    check: bool = typer.Option(False, "--verify", help="Check the hash chain of the whole file"),
    file: str = typer.Option("/var/lib/terracotta-shared/audit.log", envvar="TG_AUDIT_FILE",
                           help="Audit file (TG_AUDIT_FILE; sshd gives sessions no environment, hence the default)"),
) -> None:
    """Recent grants, mints, uses, revokes (needs the audit file)."""
    if not file or not os.path.exists(file):
        typer.echo(f"no audit file at {file or '(unset)'}: set TG_AUDIT_FILE on the broker or pass --file", err=True)
        raise typer.Exit(1)
    with open(file) as f:
        lines = f.read().splitlines()
    if check:
        try:
            typer.echo(f"chain ok: {verify(lines)} records")
            for r in unfinished(lines):
                where = "cut off by a crash" if r["crashed"] else "no outcome yet (in flight or crashed)"
                typer.echo(f"UNFINISHED {r['event']} op {r['op']} at {r['ts']}: {where}")
        except AuditError as e:
            typer.echo(f"CHAIN BROKEN: {e}", err=True)
            raise typer.Exit(1) from None
        return
    cutoff = time.time() - parse_ttl(since)
    for line in lines:
        rec = json.loads(line)
        if rec["ts"] >= cutoff:
            sys.stdout.write(line + "\n")


@policy.command("show")
def policy_show() -> None:
    """The policy in force. It comes from ta-policy and applies on merge; there is nothing to approve."""
    out = call("GET", "/admin/policy")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(out["applied_at"])) if out["applied_at"] else "not since start"
    typer.echo(f"active: {out['active']} (applied {when})")
    if out["invalid"]:
        since = time.strftime("%H:%M:%S", time.localtime(out["invalid"]["since"]))
        typer.echo(f"policy file invalid since {since}, last good policy still in force: {out['invalid']['why']}", err=True)
        raise typer.Exit(1)


@policy.command("check")
def policy_check(file: Path) -> None:
    """Validate a policy file offline (no daemon): the same loader the broker applies. For CI."""
    try:
        pol = Policy.load(file.read_text())
    except (OSError, ValueError, yaml.YAMLError) as e:  # pydantic's ValidationError is a ValueError
        typer.echo(f"invalid policy: {str(e).splitlines()[0]}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"ok: {digest(pol)}")


@keys.command("refresh")
def keys_refresh() -> None:
    """Fetch the operators' keys from GitHub now (the daemon also does it every 6 hours)."""
    out = call("POST", "/admin/keys/refresh")
    typer.echo(f"{len(out['fingerprints'])} operator key(s) in force:")
    for f in out["fingerprints"]:
        typer.echo(f"  {f}")


@app.command()
def stop() -> None:
    """Emergency stop: revoke everything, suspend installations."""
    out = call("POST", "/admin/stop")
    typer.echo(f"stopped: revoked {out['revoked']} grant(s), suspended {out['suspended']} installation(s)")
    if out["errors"]:
        typer.echo(f"INCOMPLETE ({', '.join(out['errors'])}): serving is blocked here, run stop again", err=True)
        raise typer.Exit(1)


@app.command()
def resume() -> None:
    """Lift the emergency stop."""
    call("POST", "/admin/resume")
    typer.echo("resumed: installations unsuspended, standing read refreshing")


@app.command("ssh-shell", hidden=True)
def ssh_shell() -> None:
    """Forced command for operator SSH sessions (see sshshell)."""
    from terracotta_general import sshshell

    def dispatch(argv: list[str]) -> None:
        # standalone_mode=False returns an Exit's code instead of raising it
        code = typer.main.get_command(app).main(args=argv, prog_name="terracotta-general", standalone_mode=False)
        if isinstance(code, int) and code:
            raise typer.Exit(code)

    raise typer.Exit(sshshell.main(dispatch))
