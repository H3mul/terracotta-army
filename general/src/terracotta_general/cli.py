"""The operator CLI: thin commands over the daemon's admin socket (reached over SSH)."""

import json
import os
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer

from terracotta_general.audit import AuditError, unfinished, verify
from terracotta_general.policy import parse_ttl
from terracotta_general.repo import parse_repo

app = typer.Typer(no_args_is_help=True, add_completion=False, help="terracotta-general access broker")
policy = typer.Typer(no_args_is_help=True, help="Show and activate policy changes")
keys = typer.Typer(no_args_is_help=True, help="Operator SSH keys from GitHub")
onboard = typer.Typer(no_args_is_help=True, help="Check repos for agent pushes through the git gate")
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


gate_app = typer.Typer(invoke_without_command=True, add_completion=False,
                       help="Run the git gate (no subcommand; configured by TG_* environment variables), or inspect its push budget (inside the gate pod)")
budget_app = typer.Typer(no_args_is_help=True, help="The gate's push counters, over its local control socket")
gate_app.add_typer(budget_app, name="budget")
app.add_typer(gate_app, name="gate")


@gate_app.callback()
def gate(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        from terracotta_general.gate.daemon import main
        main()


def gate_ask(msg: dict[str, Any]) -> dict[str, Any]:
    import asyncio

    from terracotta_general.gate.control import DEFAULT_SOCKET, ask
    try:
        out = asyncio.run(ask(os.environ.get("TG_GATE_CONTROL_SOCKET", DEFAULT_SOCKET), msg))
    except OSError as e:
        typer.echo(f"gate control socket not reachable ({e.__class__.__name__}): run this inside the gate pod", err=True)
        raise typer.Exit(1) from None
    if not out.get("ok"):
        typer.echo(f"refused: {out.get('error')}", err=True)
        raise typer.Exit(1)
    return out


@budget_app.command("show")
def budget_show() -> None:
    """Counted pushes in the last day (in all, and per repo) and pushes in flight."""
    out = gate_ask({"op": "show"})
    typer.echo(f"counted {out['counted']}, in flight {out['in_flight']}")
    for r, n in sorted(out["repos"].items()):
        typer.echo(f"  {r}: {n}")


@budget_app.command("reset")
def budget_reset(repo: Annotated[str, typer.Option("--repo", parser=repo_arg, metavar="OWNER/REPO", help="Only this repo's count")] = "") -> None:
    """Clear the counters (all, or --repo). Audited as gate-budget-reset."""
    typer.echo(f"cleared {gate_ask({'op': 'reset', 'repo': repo or None})['cleared']} counted push(es)")


@app.command()
def serve() -> None:
    """Run the daemon (configured by TG_* environment variables)."""
    from terracotta_general.daemon import main

    main()


@app.command()
def status() -> None:
    """Policy state, live read tokens, and what the Apps lack."""
    out = call("GET", "/admin/status")
    if out.get("policy_invalid"):
        typer.echo(f"POLICY INVALID since {time.strftime('%H:%M:%S', time.localtime(out['policy_invalid']))} (last good policy in force)")
    if out["stopped"]:
        typer.echo("EMERGENCY STOP ACTIVE (terracotta-general resume to lift)")
    if out.get("operators"):
        extra = out["operators"][1:]
        typer.echo(f"administrator: {out['operators'][0]}" + (f" (also operators: {', '.join(extra)})" if extra else ""))
    if "audit" in out:  # note these somewhere else: a truncated tail still verifies
        typer.echo(f"audit: {out['audit']['records']} records, last hash {out['audit']['last'][:16]}")
    for w in out.get("app_warnings", []):
        typer.echo(f"APP SETUP: {w}")
    typer.echo(f"policy: {out.get('policy_version') or 'local tree'}, {out['members']} member repos; PR notices: {'on' if out['notices'] else 'off'}")
    typer.echo(f"live read tokens: {len(out['reads'])}")
    for r in out["reads"]:
        typer.echo(f"  {r}")


@onboard.command("list")
def onboard_list() -> None:
    """Every repo the Pusher App is installed on, and whether it is a member the gate serves."""
    for r in call("GET", "/admin/repo-onboard/list")["repos"]:
        typer.echo(f"{r['repo']:40} {r['state']}")


@onboard.command("check")
def onboard_check(repos: Repos) -> None:
    """Read-only: is each repo a member the gate serves, and is the Pusher App installed on it."""
    for out in call("POST", "/admin/repo-onboard", json={"repos": repos})["repos"]:
        typer.echo(f"{out['repo']}: " + ("served by the gate" if out["eligible"] else f"NOT served: {out['why']}"))
        typer.echo("  Pusher App: " + ("installed" if out["pusher_installed"] else "not installed yet (install it on the repo)"))
        if not out["member"]:
            typer.echo("  to onboard: add a GitRepo document under repos/ in ta-policy (tools/repo_onboard.py writes it)")


@app.command()
def revoke(repo: Repo) -> None:
    """Revoke the repo's live read token now."""
    out = call("POST", "/admin/revoke", json={"repo": repo})
    typer.echo(f"revoked {out['revoked']} read token(s) on {repo}")


@app.command()
def check(repo: Repo) -> None:
    """Why this repo is allowed or denied."""
    out = call("GET", "/admin/check", params={"repo": repo})
    typer.echo(f"member    {'yes' if out['member'] else 'no (no GitRepo document)'}")
    typer.echo(f"read      {out['read']}")
    typer.echo(f"push      {out['push']}")
    typer.echo(f"read token held: {out['read_token_held']}")


@app.command()
def setup(repo: Repo) -> None:
    """Check the repo is a member, then print the sandbox clone command (a read token is minted when git asks)."""
    out = call("GET", "/admin/check", params={"repo": repo})
    if not out["allowed"]["read"]:
        typer.echo(f"not readable: {out['read']}", err=True)
        raise typer.Exit(1)
    typer.echo(f"read: {repo} is a member; a read token is minted per request")
    typer.echo(f"\nin the sandbox: ws repo clone {repo}")


@app.command()
def log(
    since: str = "1h",
    check: bool = typer.Option(False, "--verify", help="Check the hash chain of the whole file"),
    file: str = typer.Option("/var/lib/terracotta-shared/audit.log", envvar="TG_AUDIT_FILE",
                           help="Audit file (TG_AUDIT_FILE; sshd gives sessions no environment, hence the default)"),
) -> None:
    """Recent mints, uses, revokes (needs the audit file)."""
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


@policy.command("validate")
def policy_validate(directory: Path) -> None:
    """Validate a policy tree offline: every file, then the invariants across them. For CI."""
    from terracotta_general.policy_tree import PolicySet, TreeError, load_tree

    try:
        tree = load_tree(directory)
        pol = PolicySet(tree)
    except TreeError as e:
        for p in e.problems:
            typer.echo(str(p), err=True)
        raise typer.Exit(1) from None
    if tree.broker is None:
        typer.echo("warning: no GitBroker document under brokers/: the git broker and gate deny every request", err=True)
    from terracotta_general.policy_tree.pack import stamp_engine
    stamp = stamp_engine(directory.resolve().parent)  # the engine that just validated it: `pack` writes it as min_engine
    typer.echo(f"ok: {len(pol.repos)} member repos (validated with engine {stamp})")


@policy.command("outcome")
def policy_outcome(directory: Path, entries: Annotated[list[Path] | None, typer.Argument()] = None) -> None:
    """A workflow or app entry with `outcome: code` may only name member repos with push enabled in the tree at DIRECTORY (default entries: workflows apps)."""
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


@policy.command("schema")
def policy_schema(out: Path) -> None:
    """Write the JSON Schemas (git-broker.schema.json, git-repo.schema.json) into OUT."""
    from terracotta_general.policy_tree.pack import schemas

    out.mkdir(parents=True, exist_ok=True)
    for name, text in schemas().items():
        (out / name).write_text(text)
        typer.echo(str(out / name))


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
    typer.echo("resumed: installations unsuspended")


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
