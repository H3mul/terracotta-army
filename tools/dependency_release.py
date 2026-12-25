#!/usr/bin/env python3
"""Automatic dependency merges and release tags. Renovate runs on the owner's token, so neither the PR author nor the branch name
proves a PR is Renovate's: what counts is that its diff holds nothing but version bumps in the dependency files.

  dependency_release.py automerge OWNER/REPO PR    auto-merge on for the routine Renovate PR, off for every other PR
  dependency_release.py tag OWNER/REPO SHA         tag the next patch version if only such PRs were merged since the last tag

Needs GH_TOKEN and the `gh` CLI. A tag only starts the release: publishing still waits for a human (docs/release.md)."""
import json
import re
import subprocess
import sys

ROUTINE = "renovate/routine"  # the groupName in renovate.json: no majors, no 0.x minors
V = r"[\w.:@/+-]+"  # a version, tag or digest: no spaces, quotes or shell characters
# file -> what every changed line must look like; None: generated, not checked line by line
LINES = {
    r"(general|controller|workspace)/Dockerfile": rf"FROM {V}( AS \w+)?|ARG \w+_(VERSION|SHA256)={V}",
    r"\.github/workflows/[\w-]+\.yml": rf"\s*(- )?uses: {V}(\s+#.*)?",
    r"workspace/tools/package\.json": r'\s*"[@\w./-]+": "\d[\w.+-]*",?',
    r"(general|controller)/pyproject\.toml": r'\s*"[\w.-]+(\[[\w,-]+\])?[<>=~!]=?[\w.,<>=~!*]+",?',
    r"workspace/tools/package-lock\.json|(general|controller)/uv\.lock": None,
}


def only_versions(files: list[dict]) -> str:
    """-> "" when the diff is only version bumps, else the reason it is not."""
    if not files:
        return "no files"
    for f in files:
        rule = next((r for p, r in LINES.items() if re.fullmatch(p, f["filename"])), "")
        if rule == "" or f.get("status") != "modified":
            return f"{f['filename']} is not a dependency file, or was added, removed or renamed"
        if rule is None:
            continue
        if not f.get("patch"):
            return f"{f['filename']}: GitHub gives no diff"
        for line in f["patch"].splitlines():
            if line[:1] in "+-" and not re.fullmatch(rule, line[1:]):
                return f"{f['filename']}: not a version bump: {line[:120]!r}"
    return ""


def not_renovate(repo: str, pr: dict, files: list[dict]) -> str:
    head = pr["head"]
    if (head.get("repo") or {}).get("full_name") != repo or pr["user"]["login"] != repo.split("/")[0]:
        return "not opened by the owner's token from this repo"
    if not head["ref"].startswith("renovate/"):
        return f"branch {head['ref']!r} is not Renovate's"
    return only_versions(files)


def next_tag(tag: str) -> str:
    major, minor, patch = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag).groups()
    return f"v{major}.{minor}.{int(patch) + 1}"


def sh(*cmd: str) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()


def api(path: str):
    return json.loads(sh("gh", "api", path))


def files_of(repo: str, n: int) -> list[dict]:
    pages = json.loads(sh("gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls/{n}/files?per_page=100"))
    return [f for page in pages for f in page]


def automerge(repo: str, n: str) -> None:
    pr = api(f"repos/{repo}/pulls/{int(n)}")
    if pr["state"] != "open":
        return print("not open")
    why = not_renovate(repo, pr, files_of(repo, pr["number"])) or ("" if pr["head"]["ref"] == ROUTINE else "not the routine group")
    print(f"#{n}: {why or 'only version bumps'}")
    if not why and not pr["auto_merge"] and not pr["draft"]:
        # --match-head-commit: a push after this check must be checked again before it can merge
        sh("gh", "pr", "merge", n, "-R", repo, "--auto", "--merge", "--match-head-commit", pr["head"]["sha"])
        print("auto-merge on")
    elif why and pr["auto_merge"]:
        sh("gh", "pr", "merge", n, "-R", repo, "--disable-auto")
        print("auto-merge off: it is only for the routine Renovate PR; merge this one by hand")


def tag(repo: str, sha: str) -> None:
    if api(f"repos/{repo}/commits/main")["sha"] != sha:
        return print("main has moved on: its own CI run decides")
    last = sh("git", "describe", "--tags", "--abbrev=0", "--match", "v*", sha)
    commits = sh("git", "rev-list", "--first-parent", f"{last}..{sha}").split()
    if not commits:
        return print(f"nothing since {last}")
    for c in commits:
        prs = [p for p in api(f"repos/{repo}/commits/{c}/pulls") if p["merge_commit_sha"] == c]
        why = "; ".join(filter(None, (not_renovate(repo, p, files_of(repo, p["number"])) for p in prs))) if prs else "not from a PR"
        if why:
            return print(f"no tag: {c[:7]} since {last}: {why}. Tag this release by hand.")
    new = next_tag(last)
    sh("gh", "api", f"repos/{repo}/git/refs", "-f", f"ref=refs/tags/{new}", "-f", f"sha={sha}")
    print(f"tagged {new} at {sha[:7]} ({len(commits)} dependency merges since {last}); it waits for approval")


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("automerge", "tag"):
        sys.exit(__doc__)
    {"automerge": automerge, "tag": tag}[sys.argv[1]](*sys.argv[2:])
