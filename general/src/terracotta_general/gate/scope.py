"""The rules that need git (G16): what the commits of a push change, and whether a ref moves forward only.

Run in the gate process after the pure `check` and after the quarantine location is vetted. Every commit the push adds
is diffed on its own, so a revert in the same push cannot hide a blob that already landed in history. "Added" means not
reachable from the ref's old value or from the default branch: those are trusted history. Being reachable from some other
upstream branch is not trust (a human's work in progress must not be promoted to `main` unchecked). A rename is a delete plus an add (both
sides are checked); a merge commit counts only the paths where it differs from every parent.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from terracotta_general.gate.gitrun import git
from terracotta_general.gate.validator import (
    MAX_COMMITS,
    MAX_PATHS,
    RULES,
    Gate,
    RefUpdate,
    Verdict,
    matches_path,
)

SPECIAL_MODES = {"120000", "160000"}  # symlink, gitlink (submodule)


def _refuse(rule: str, ref: str, detail: str = "") -> Verdict:
    return Verdict(False, rule, f"{RULES[rule]}: {(detail or ref)[:120]!r}")


def _parse(raw: bytes) -> dict[str, str]:
    """`git diff-tree -r -z --raw --no-renames` output -> {path: destination mode}. A path in a deleted state has mode 000000."""
    parts = raw.split(b"\0")
    out: dict[str, str] = {}
    for meta, path in zip(parts[0::2], parts[1::2], strict=False):
        if meta.startswith(b":"):
            out[path.decode("utf-8", "surrogateescape")] = meta.split()[1].decode()
    return out


async def check_scope(updates: Sequence[RefUpdate], gate: Gate, default_branch: str | None, cache_dir: Path, objects_env: Mapping[str, str]) -> Verdict:
    env = {"GIT_DIR": str(cache_dir), **objects_env}

    async def run(*args: str) -> tuple[int, bytes]:
        r = await git(*args, env=env)
        return r.rc, r.out

    total = 0
    for u in updates:
        if u.deletes:
            continue
        name = u.ref.removeprefix("refs/heads/")
        protected = gate.is_protected(name, default_branch)
        if not u.creates and (protected or not gate.force):
            rc, _ = await run("merge-base", "--is-ancestor", u.old, u.new)
            if rc != 0:
                return _refuse("ff-only-protected" if protected else "no-force", u.ref)
        if gate.paths is None and not protected:
            continue  # no scope: the whole repo, as `ta/**` always was
        if default_branch is None:
            return _refuse("path-scope", u.ref, "default branch unknown")
        trusted = ["refs/heads/" + default_branch, *([] if u.creates else [u.old])]
        rc, out = await run("rev-list", "--parents", f"--max-count={MAX_COMMITS + 1}", u.new, "--not", *trusted)
        if rc != 0:
            return _refuse("path-scope", u.ref, "cannot list the pushed commits")
        commits = [line.split() for line in out.decode().splitlines() if line]
        if len(commits) > MAX_COMMITS:
            return _refuse("size-per-push", u.ref, f"more than {MAX_COMMITS} commits")
        for commit, *parents in commits:
            if len(parents) > 1 and protected:
                return _refuse("no-merge-protected", u.ref, commit)
            changed: dict[str, str] | None = None
            for p in parents or [""]:
                args = ("diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-commit-id", *((p,) if p else ("--root",)), commit)
                rc, raw = await run(*args)
                if rc != 0:
                    return _refuse("path-scope", u.ref, f"cannot diff {commit}")
                one = _parse(raw)
                changed = one if changed is None else {k: v for k, v in changed.items() if k in one}  # a merge: only what differs from every parent
            total += len(changed or {})
            if total > MAX_PATHS:
                return _refuse("size-per-push", u.ref, f"more than {MAX_PATHS} changed paths")
            for path, mode in (changed or {}).items():
                if gate.paths is not None and not any(matches_path(s, path) for s in gate.paths):
                    return _refuse("path-scope", u.ref, path)
                if mode in SPECIAL_MODES or any(c.casefold().startswith(".git") for c in path.split("/")):
                    return _refuse("special-entry", u.ref, path)
    return Verdict(True)
