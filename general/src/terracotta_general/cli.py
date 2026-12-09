"""The operator CLI: thin commands over the daemon's admin socket (reached over SSH)."""

import json
import os
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import yaml
from pydantic import ValidationError

from terracotta_general.audit import AuditError, unfinished, verify
from terracotta_general.lifecycle import digest
from terracotta_general.policy import Policy, Tier, parse_ttl
from terracotta_general.policy_tree.models import path
from terracotta_general.repo import parse_repo

app = typer.Typer(no_args_is_help=True, add_completion=False, help="terracotta-general access broker")
grant = typer.Typer(no_args_is_help=True, help="Request time-boxed repo access")
policy = typer.Typer(no_args_is_help=True, help="Show and activate policy changes")
keys = typer.Typer(no_args_is_help=True, help="Operator SSH keys from GitHub")
onboard = typer.Typer(no_args_is_help=True, help="Repo-onboard repos for unattended agent pushes to ta/**")
app.add_typer(grant, name="grant")
app.add_typer(onboard, name="repo-onboard")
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


def call(method: str, path: str, **kw: Any) -> dict[str, Any]:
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
    return dict(out)


@app.command()
def gate() -> None:
    """Run the git gate (private repos in write.push.gate push through it; configured by TG_* environment variables)."""
    from terracotta_general.gate.daemon import main
    main()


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
        broad = sel == "all" and imp.get("read")
        typer.echo(f"reader App on {login}: {sel or 'unknown'} repositories"
                   + ("  <- WARNING: every repo of the account, now and later, counts as installed" if broad else ""))
    if imp.get("read"):
        typer.echo("implied by installation: read")
    for w in out.get("app_warnings", []):
        typer.echo(f"APP SETUP: {w}")
    push = out.get("push", {})
    if push.get("enabled"):
        typer.echo(f"push tier: on ({len(push['tokens'])} live token(s)); repo-onboard: local gh (scripts/repo-onboard.sh)")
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


@onboard.command("list")
def harden_list() -> None:
    """Every repo the Pusher App is installed on, and whether it is confined."""
    for r in call("GET", "/admin/repo-onboard/list")["repos"]:
        typer.echo(f"{r['repo']:40} {r['state']}")


@onboard.command("check")
def harden_check(repos: Repos) -> None:
    """Read-only: where these repos stand and what scripts/repo-onboard.sh would change."""
    for out in call("POST", "/admin/repo-onboard", json={"repos": repos, "apply": False})["repos"]:
        repo = out["repo"]
        typer.echo(f"{repo}: {'push-eligible by policy' if out['eligible'] else 'NOT yet in ' + path(Policy, 'write.push.allow') + ': ' + out['why']}")
        if out.get("kind") == Tier.GATE:
            typer.echo("  profile: gate (private repo without rulesets: no rulesets are written, the git gate enforces ta/** "
                       "for pushes; nothing at GitHub does)")
            typer.echo("  to onboard or repair: scripts/repo-onboard.sh " + repo + " --gate (your own gh login)")
            typer.echo("  Pusher App: " + ("installed" if out["pusher_installed"] else "not installed yet (the script adds it)"))
            for f in out["ci"]:
                typer.echo(f"  CI exposure: {f}" + ("  (accepted by policy)" if out["ci_accepted"] else ""))
            continue
        if out.get("kind", Tier.STANDARD) != Tier.STANDARD:
            typer.echo(f"  profile: {out['kind']} (admin bypass in pull-request mode only; "
                       + ("static-only CI" if out["kind"] == Tier.CRITICAL else "agent-paths check required") + ")")
        typer.echo("  to onboard or repair: scripts/repo-onboard.sh " + repo + " (your own gh login; the broker only checks)")
        typer.echo(f"  rulesets now: {', '.join(out['have']) or 'none'}; the script writes: {', '.join(out['will_write'])}")
        typer.echo("  confined: " + ("yes" if out["confined"] is None else f"no, {out['confined']}"))
        typer.echo("  Pusher App: " + ("installed" if out["pusher_installed"] else "not installed yet (the script adds it once confined)"))
        if out["branches"]:
            typer.echo(f"  branches that become admin-only: {', '.join(out['branches'][:20])}")
        for f in out["ci"]:
            typer.echo(f"  CI exposure: {f}" + ("  (accepted by policy)" if out["ci_accepted"] else ""))
        if out["ci"] and not out["ci_accepted"]:
            typer.echo("    onboarding does not fix this: add `branches-ignore: ['ta/**']` to those workflows, or accept it in ta-policy")


@onboard.command("template")
def harden_template() -> None:
    """The ruleset JSON `repo-onboard` writes, from the live policy profile (what scripts/repo-onboard.sh writes)."""
    typer.echo(json.dumps(call("GET", "/admin/repo-onboard/template")["rulesets"], indent=2))


@app.command()
def revoke(repo: Repo, level: str = typer.Argument("", help="read or push; empty = both")) -> None:
    """Revoke grants now."""
    out = call("POST", "/admin/revoke", json={"repo": repo, "level": level})
    typer.echo(f"revoked {out['revoked']} grant(s) on {repo}")


@app.command()
def check(repo: Repo) -> None:
    """Why this repo is allowed or denied."""
    out = call("GET", "/admin/check", params={"repo": repo})
    for k in ("standing", "read"):
        typer.echo(f"{k:9} {out[k]}")
    typer.echo(f"protection {out['protection']}")
    typer.echo(f"push      {out.get('push', 'off')}")
    for k, v in out.get("limits", {}).items():
        typer.echo(f"ad hoc {k}: {v}")
    typer.echo(f"standing token held: {out['standing_token']}")
    for a in out["active"]:
        typer.echo(f"active grant: {a['id']} ({a['level']})")


@app.command()
def setup(repo: Repo) -> None:
    """Grant read if needed, then print the sandbox clone command (writes: repo-onboard the repo, or push it yourself)."""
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
        why = ("; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg'].removeprefix('Value error, ')}" for x in e.errors()[:3])
               if isinstance(e, ValidationError) else str(e).splitlines()[0])
        typer.echo(f"invalid policy: {why}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"ok: {digest(pol)}")


@policy.command("validate")
def policy_validate(directory: Path) -> None:
    """Validate a policy tree offline: every file, then the invariants across them. For CI."""
    from terracotta_general.policy_tree import PolicySet, TreeError

    try:
        pol = PolicySet.load(directory)
    except TreeError as e:
        for p in e.problems:
            typer.echo(str(p), err=True)
        raise typer.Exit(1) from None
    typer.echo(f"ok: {len(pol.repos)} repos, {len(pol.critical)} critical")


@policy.command("outcome")
def policy_outcome(directory: Path, entries: Annotated[list[Path] | None, typer.Argument()] = None) -> None:
    """A workflow or app entry with `outcome: code` may only name repos with a push-tier file in the tree at DIRECTORY (default entries: workflows apps)."""
    from terracotta_general.policy_tree import TreeError, load_tree
    from terracotta_general.policy_tree.ci import outcome_violations

    try:
        tree = load_tree(directory)
    except TreeError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from None
    files = {str(f): f.read_text() for d in (entries or [Path("workflows"), Path("apps")]) for f in sorted(d.glob("*.y*ml"))}
    bad = outcome_violations(tree, files)
    typer.echo("\n".join(bad) or f"outcome check ok ({len(files)} entries)")
    raise typer.Exit(1 if bad else 0)


@policy.command("agent-paths")
def policy_agent_paths(directory: Path, base: str, head: str) -> None:
    """A PR from `ta/**` may touch only the policy remote's agent-writable paths. Run in the BASE checkout; HEAD is fetched as data."""
    from terracotta_general.policy_tree import TreeError, load_tree
    from terracotta_general.policy_tree.ci import agent_patterns, diff_raw, path_violations

    try:
        bad = path_violations(diff_raw(base, head), agent_patterns(load_tree(directory)))
    except TreeError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from None
    typer.echo("\n".join(bad) or "agent-paths ok")
    raise typer.Exit(1 if bad else 0)


@policy.command("schema")
def policy_schema(out: Path) -> None:
    """Write the JSON Schemas (root.schema.json, repo.schema.json) into OUT."""
    from terracotta_general.policy_tree.pack import schemas

    out.mkdir(parents=True, exist_ok=True)
    for name, text in schemas().items():
        (out / name).write_text(text)
        typer.echo(str(out / name))


@policy.command("migrate")
def policy_migrate(
    broker: Path, out: Path,
    critical: Annotated[Path | None, typer.Option(help="hardening/critical.toml")] = None,
    admin: Annotated[str | None, typer.Option(help="Login that replaces ${TA_ADMIN} in the old file")] = None,
) -> None:
    """Write a policy tree into OUT from the old broker.yaml (and critical.toml), then check it decides exactly as the old files do."""
    from terracotta_general.policy_tree import PolicySet
    from terracotta_general.policy_tree.migrate import compare, migrate, subst, write_tree

    try:
        text = broker.read_text()
        toml = critical.read_text() if critical else None
        files = migrate(text, toml, admin)
        write_tree(files, out)
        new, old = PolicySet.load(out), Policy.load(subst(text, admin))
    except (OSError, ValueError) as e:
        typer.echo(f"cannot migrate: {e}", err=True)
        raise typer.Exit(1) from None
    pushable = set(old.write.push.critical)
    sweep_only = [n for f, d in files.items() if d.get("tier") == "critical" and (n := f.removeprefix("repos/").removesuffix(".yaml")) not in pushable]
    diffs = compare(old, new, sweep_only=sweep_only)
    for d in diffs:
        typer.echo(d, err=True)
    typer.echo(f"wrote {len(files)} files to {out}" + (f"; {len(diffs)} differences from the old policy" if diffs else "; identical to the old policy"))
    raise typer.Exit(1 if diffs else 0)


@policy.command("pack")
def policy_pack(root: Path, out: Path, version: str, commit: str) -> None:
    """Validate ROOT/policy and write the release asset and manifest.json into OUT."""
    from terracotta_general.policy_tree import TreeError
    from terracotta_general.policy_tree.pack import pack

    try:
        typer.echo(str(pack(root, out, version, commit)))
    except TreeError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from None
    except ValueError as e:
        typer.echo(f"cannot pack: {e}", err=True)
        raise typer.Exit(1) from None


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
