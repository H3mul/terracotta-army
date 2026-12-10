"""`ws <resource> <verb>`: grammar, help, aliases, checkout freshness and spec submissions (ta-workspace-pod 7.2, 7.3, 7.9-7.11)."""

import importlib.machinery
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

BIN = pathlib.Path(__file__).parents[1] / "bin"
WS = BIN / "ws"
GUARD = '''
from dataclasses import dataclass
RULES = {"path-outside": "a file is outside the change's own folder", "store-unknown": "the store is not in stores.yaml"}
@dataclass
class Verdict:
    ok: bool
    rule: str = ""
def check(pr, files, registry, sha, info=None):
    store, change = pr["head"]["ref"].split("/")[1:3]
    if store not in registry["stores"]:
        return Verdict(False, "store-unknown")
    prefix = f"{store}/openspec/changes/{change}/"
    return Verdict(all(f["filename"].startswith(prefix) for f in files), "path-outside")
'''


def load():
    loader = importlib.machinery.SourceFileLoader("ws_cmd", str(WS))
    spec = importlib.util.spec_from_loader("ws_cmd", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def sh(*cmd, cwd=None, env=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    assert not check or r.returncode == 0, r.stderr
    return r


class Rig:
    def __init__(self, tmp):
        self.root, self.home, self.up = tmp / "ws", tmp / "home", tmp / "up"
        for d in (self.root / "dev", self.home, self.up):
            d.mkdir(parents=True)
        self.env = {**os.environ, "WS_ROOT": str(self.root), "HOME": str(self.home), "WS_STATUS": str(tmp / "none.status"),
                    "OPENSPEC_REGISTRY": str(tmp / "registry.yaml"), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x", "GIT_CONFIG_GLOBAL": str(tmp / "gitconfig"),
                    "GIT_CONFIG_SYSTEM": "/dev/null", "WS_STATE": str(tmp / "state")}
        (tmp / "gitconfig").write_text("[init]\n\tdefaultBranch = main\n")

    def ws(self, *args, cwd=None, check=False):
        return sh(sys.executable, str(WS), *args, cwd=cwd or self.root, env=self.env, check=check)

    def git(self, cwd, *a):
        return sh("git", "-C", str(cwd), *a, env=self.env).stdout

    def upstream(self, name, files):
        """A bare upstream with one commit of `files`, and a work clone used to add more commits."""
        bare, work = self.up / f"{name}.git", self.up / f"{name}-work"
        sh("git", "init", "-q", "--bare", str(bare), env=self.env)
        sh("git", "clone", "-q", str(bare), str(work), env=self.env)
        self.commit(work, files, "first")
        return bare, work

    def commit(self, work, files, msg):
        for p, text in files.items():
            (work / p).parent.mkdir(parents=True, exist_ok=True)
            (work / p).write_text(text)
        self.git(work, "add", "-A")
        self.git(work, "commit", "-q", "-m", msg)
        self.git(work, "push", "-q", "origin", "HEAD:main")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_every_verb_has_complete_help():
    ws = load()
    for res, (purpose, env, related, verbs) in ws.RESOURCES.items():
        assert purpose and env and related and verbs, res
        for verb, (fn, usage, what, example, changes, exits) in verbs.items():
            assert callable(fn) and usage.startswith(f"ws {res} {verb}") and what and example.startswith(f"ws {res} {verb}") and changes and exits, (res, verb)
    assert "### `ws tool request" in ws.markdown()


def test_help_and_bad_usage(rig):
    assert "ws repo" in rig.ws("help").stdout
    r = rig.ws("repo", "--help")
    assert r.returncode == 0 and "ws repo pull" in r.stdout
    r = rig.ws("repo", "bogus")
    assert r.returncode == 2 and "unknown verb" in r.stderr and "ws repo clone" in r.stderr
    r = rig.ws("repo", "start", "x")
    assert r.returncode == 2 and "usage:" in r.stderr
    assert rig.ws("nonsense").returncode == 2


def test_old_spellings_still_work_and_say_so(rig):
    r = rig.ws("store", "sync")
    assert r.returncode == 0 and "`ws store sync` is now `ws openspec sync`" in r.stderr
    r = rig.ws("clone", "not-a-repo")
    assert r.returncode == 2 and "`ws clone` is now `ws repo clone`" in r.stderr
    r = rig.ws("ci", "status")  # the new spelling must not warn
    assert "is now" not in r.stderr


def test_repo_pull_and_start(rig):
    bare, work = rig.upstream("api", {"a.txt": "1\n"})
    d = rig.root / "dev" / "api"
    sh("git", "clone", "-q", str(bare), str(d), env=rig.env)
    assert "api" in rig.ws("repo", "list").stdout and "0 behind" in rig.ws("repo", "list").stdout
    rig.commit(work, {"a.txt": "2\n"}, "second")
    r = rig.ws("repo", "pull", "api", "--check", "0")
    assert r.returncode == 1 and "1 commit(s) behind" in r.stdout
    assert rig.ws("repo", "pull", "api").returncode == 0 and (d / "a.txt").read_text() == "2\n"
    r = rig.ws("repo", "start", "api", "ta/fix")
    assert r.returncode == 0 and "cut from origin/main" in r.stdout
    assert rig.git(d, "symbolic-ref", "--short", "HEAD").strip() == "ta/fix"
    (d / "a.txt").write_text("dirty\n")
    r = rig.ws("repo", "start", "api", "ta/second")
    assert r.returncode == 1 and "uncommitted" in r.stderr
    assert (d / "a.txt").read_text() == "dirty\n"  # nothing discarded
    r = rig.ws("repo", "pull", "api")
    assert r.returncode == 1 and "not main" in r.stderr


def test_start_refuses_a_non_ta_branch_and_an_existing_one(rig):
    bare, _ = rig.upstream("api", {"a.txt": "1\n"})
    sh("git", "clone", "-q", str(bare), str(rig.root / "dev" / "api"), env=rig.env)
    assert rig.ws("repo", "start", "api", "feature").returncode == 2
    assert rig.ws("repo", "start", "api", "ta/x").returncode == 0
    rig.git(rig.root / "dev" / "api", "switch", "-q", "main")
    assert "already exists" in rig.ws("repo", "start", "api", "ta/x").stderr


def spec_repo(rig):
    bare, work = rig.upstream("spec", {
        "stores.yaml": "stores:\n  terracotta-army: {}\n", "tools/spec_guard.py": GUARD,
        "terracotta-army/.openspec-store/store.yaml": "version: 1\nid: terracotta-army\n",
        "terracotta-army/openspec/changes/.gitkeep": ""})
    sh("git", "clone", "-q", str(bare), str(rig.root / "openspec"), env=rig.env)
    return rig.root / "openspec", work


def test_openspec_new_start_and_submit_precheck(rig):
    root, _ = spec_repo(rig)
    r = rig.ws("openspec", "new", "terracotta-army", "demo")
    assert r.returncode == 0, r.stderr
    p = root / "terracotta-army/openspec/changes/demo/proposal.md"
    assert p.is_file() and not (p.parent / ".openspec.yaml").exists()
    assert rig.git(root, "symbolic-ref", "--short", "HEAD").strip() == "ta/terracotta-army/demo"
    # a clean submit commits the change folder (the pull request itself needs the gate, absent here)
    r = rig.ws("openspec", "submit", "terracotta-army", "demo", "--title", "demo change")
    assert rig.git(root, "log", "-1", "--format=%s").strip() == "demo change", r.stderr
    # a file outside the change folder is refused before anything is committed
    (root / "terracotta-army/openspec/specs").mkdir(parents=True)
    (root / "terracotta-army/openspec/specs/x.md").write_text("x\n")
    r = rig.ws("openspec", "submit", "terracotta-army", "demo")
    assert r.returncode == 1 and "path-outside" in r.stderr
    assert rig.git(root, "log", "-1", "--format=%s").strip() == "demo change"


def test_openspec_names_are_validated(rig):
    spec_repo(rig)
    assert rig.ws("openspec", "new", "terracotta-army", "Bad Name").returncode == 2
    assert rig.ws("openspec", "new", "terracotta-army", "archive").returncode == 2
    assert rig.ws("openspec", "new", "no-such-store", "x").returncode == 2


def test_status_json_and_openspec_section(rig):
    spec_repo(rig)
    rig.ws("openspec", "start", "terracotta-army", "demo")
    o = json.loads(rig.ws("status", "--json").stdout)
    assert o["openspec"]["checkout"]["branch"] == "ta/terracotta-army/demo"
    assert [s["id"] for s in o["openspec"]["stores"]] == ["terracotta-army"]
    assert o["openspec"]["branches"] == [{"name": "ta/terracotta-army/demo", "ahead": 0}]
    text = rig.ws("status").stdout
    assert "openspec (ws openspec)" in text and "terracotta-army" in text


def test_status_check_fails_without_a_supervisor_and_says_what_to_do(rig):
    r = rig.ws("status", "--check")
    assert r.returncode == 1 and "FAIL supervisor running" in r.stdout
    o = json.loads(rig.ws("status", "--check", "--json").stdout)
    assert any(c["level"] == "FAIL" and c["hint"] for c in o["checks"])


def test_tool_list_and_the_vetted_list_gate(rig, tmp_path):
    seed = tmp_path / "seed.toml"
    seed.write_text('[tools]\nkubeseal = "0.41.2"\n')
    rig.env["WS_TOOL_SEED"] = str(seed)
    out = rig.ws("tool", "list").stdout
    assert "kubeseal" in out and "0.41.2" in out
    r = rig.ws("tool", "install", "shellcheck")
    assert r.returncode == 3 and "not on the vetted list" in r.stderr
    assert rig.ws("tool", "request", "x", "--version", "1", "--why", "y").returncode == 3


def test_the_command_reference_is_generated_from_the_table():
    ref = pathlib.Path(__file__).parents[2] / "docs" / "ws.md"
    assert ref.read_text() == load().markdown() + "\n", "docs/ws.md is stale: python3 workspace/bin/ws help --markdown > docs/ws.md"


def test_ws_tool_hands_over_to_ws_tool(rig, tmp_path):
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / "mise.toml").write_text("[tools]\n")
    rig.env["PATH"] = f"{BIN}:{rig.env['PATH']}"
    r = rig.ws("tool", "detect", "-C", str(tmp_path / "proj"))
    assert r.returncode == 0 and "mise" in r.stdout
