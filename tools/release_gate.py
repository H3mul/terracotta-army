#!/usr/bin/env python3
"""Tag gate for ci.yml (ta-release-speed D2): a `v*` tag releases only a commit that is on main and has green `general`, `secrets`
and `integration` check-runs. Fails closed: missing, pending past the timeout, red, or not on main all refuse.

  release_gate.py OWNER/REPO SHA        needs GH_TOKEN and the `gh` CLI; exit 0 pass, 1 refuse"""
import json
import subprocess
import sys
import time

REQUIRED = ("general", "secrets", "integration")
ON_MAIN = ("identical", "behind")  # compare main...SHA: the SHA is main's head or an ancestor of it


def decide(check_runs: list[dict], compare_status: str, required=REQUIRED) -> tuple[str, str]:
    """-> ("ok" | "wait" | "fail", reason). `wait` means a required run exists or may still appear."""
    if compare_status not in ON_MAIN:
        return "fail", f"the commit is not on main (compare says {compare_status!r})"
    by_name: dict[str, list[dict]] = {}
    for r in check_runs:
        by_name.setdefault(r.get("name", ""), []).append(r)
    waiting = []
    for name in required:
        runs = by_name.get(name, [])
        if any(r.get("status") == "completed" and r.get("conclusion") == "success" for r in runs):
            continue
        if any(r.get("status") != "completed" for r in runs) or not runs:
            waiting.append(name)
            continue
        return "fail", f"{name} finished {sorted({str(r.get('conclusion')) for r in runs})}, not success"
    return ("wait", "waiting for " + ", ".join(waiting)) if waiting else ("ok", "all required checks are green on main")


def gh(*args: str) -> str:
    return subprocess.run(["gh", "api", *args], capture_output=True, text=True, check=True).stdout


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 1
    repo, sha = argv
    for attempt in range(40):  # 40 x 30 s: a tag pushed right after the merge waits for CI instead of failing
        try:
            runs = [json.loads(line) for line in gh("--paginate", f"repos/{repo}/commits/{sha}/check-runs", "--jq", ".check_runs[] | {name, status, conclusion}").splitlines() if line.strip()]
            status = gh(f"repos/{repo}/compare/main...{sha}", "--jq", ".status").strip()
        except (subprocess.CalledProcessError, json.JSONDecodeError) as e:
            print(f"release gate: could not read GitHub ({e}); refusing", file=sys.stderr)
            return 1
        verdict, why = decide(runs, status)
        print(f"release gate: {verdict}: {why}")
        if verdict != "wait":
            return 0 if verdict == "ok" else 1
        time.sleep(30)
    print("release gate: gave up waiting; refusing", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
