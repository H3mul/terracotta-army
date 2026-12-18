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


def test_settle_after_merge_returns_to_main_and_frees_the_branch_name(rig):
    bare, work = rig.upstream("api", {"a.txt": "1\n"})
    d = rig.root / "dev" / "api"
    sh("git", "clone", "-q", str(bare), str(d), env=rig.env)
    mod = load()
    mod.MERGED_FILE = pathlib.Path(rig.env["WS_STATE"]) / "merged-branches.json"
    assert rig.ws("repo", "start", "api", "ta/x").returncode == 0
    (d / "b.txt").write_text("b\n")
    rig.git(d, "add", "-A")
    rig.git(d, "commit", "-q", "-m", "work")
    rig.git(d, "push", "-q", "origin", "HEAD:refs/heads/ta/x")
    rig.commit(work, {"b.txt": "b\n"}, "squash of ta/x")  # the merge: same content, a different commit
    mod.note_merged("", "ta/x")
    mod.settle(d, "ta/x")
    assert rig.git(d, "symbolic-ref", "--short", "HEAD").strip() == "main"
    assert "ta/x" not in rig.git(d, "branch", "--list") and (d / "b.txt").exists()
    # the name is reusable: the stale remote tip is absorbed so the next push fast-forwards
    assert rig.ws("repo", "start", "api", "ta/x").returncode == 0
    assert rig.git(d, "push", "origin", "HEAD:refs/heads/ta/x") is not None


def test_settle_keeps_unpushed_work(rig):
    bare, _ = rig.upstream("api", {"a.txt": "1\n"})
    d = rig.root / "dev" / "api"
    sh("git", "clone", "-q", str(bare), str(d), env=rig.env)
    mod = load()
    assert rig.ws("repo", "start", "api", "ta/y").returncode == 0
    rig.git(d, "push", "-q", "origin", "HEAD:refs/heads/ta/y")
    (d / "c.txt").write_text("c\n")
    rig.git(d, "add", "-A")
    rig.git(d, "commit", "-q", "-m", "unpushed")
    mod.settle(d, "ta/y")
    assert rig.git(d, "symbolic-ref", "--short", "HEAD").strip() == "ta/y"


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
    assert r.returncode == 3 and "on no list" in r.stderr


def test_the_command_reference_is_generated_from_the_table():
    ref = pathlib.Path(__file__).parents[2] / "docs" / "ws.md"
    assert ref.read_text() == load().markdown() + "\n", "docs/ws.md is stale: python3 workspace/bin/ws help --markdown > docs/ws.md"


def test_ws_tool_hands_over_to_ws_tool(rig, tmp_path):
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / "mise.toml").write_text("[tools]\n")
    rig.env["PATH"] = f"{BIN}:{rig.env['PATH']}"
    r = rig.ws("tool", "detect", "-C", str(tmp_path / "proj"))
    assert r.returncode == 0 and "mise" in r.stdout


# ---- WorkspaceTool: sync, install and request (ta-policy-tree 14.3) ----

import http.server
import threading

import yaml

GH = {"name": "shellcheck", "spec": "github:koalaman/shellcheck", "version": "0.10.0", "sha256": {"linux-x64": "a" * 64}}
AQ = {"name": "kubeseal", "spec": "aqua:bitnami-labs/sealed-secrets", "version": "0.41.2", "sha256": {}}
SERVED: dict = {"code": 200, "body": {"policy": "v1", "tools": [AQ, GH]}}


class FakeBroker(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = json.dumps(SERVED["body"]).encode()
        self.send_response(SERVED["code"])
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@pytest.fixture
def broker(rig, tmp_path):
    srv = http.server.HTTPServer(("127.0.0.1", 0), FakeBroker)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "token").write_text("t")
    (tmp_path / "contract").write_text("1")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "mise").write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/mise.calls\necho "$NPM_CONFIG_IGNORE_SCRIPTS $PIP_ONLY_BINARY" >> {tmp_path}/mise.env\n')
    (bin_ / "mise").chmod(0o755)
    rig.env.update(TG_BROKER=f"http://127.0.0.1:{srv.server_port}", TG_TOKEN_FILE=str(tmp_path / "token"), TG_CONTRACT_FILE=str(tmp_path / "contract"),
                   WS_TOOL_POLICY_CONF=str(tmp_path / "conf.toml"), PATH=f"{bin_}:{BIN}:{rig.env['PATH']}", WS_TOOL_SEED=str(tmp_path / "none.toml"))
    SERVED.update(code=200, body={"policy": "v1", "tools": [AQ, GH]})
    yield rig
    srv.shutdown()


def test_sync_writes_pins_with_checksums_and_installs_without_scripts(broker, tmp_path):
    r = broker.ws("tool", "sync")
    assert r.returncode == 0, r.stderr
    conf = (tmp_path / "conf.toml").read_text()
    assert '"aqua:bitnami-labs/sealed-secrets" = "0.41.2"' in conf and 'checksum = "sha256:' + "a" * 64 in conf
    assert "aqua:bitnami-labs/sealed-secrets github:koalaman/shellcheck" in (tmp_path / "mise.calls").read_text()
    assert (tmp_path / "mise.env").read_text().strip() == "true :all:"  # no npm lifecycle scripts, no pipx source builds


def test_sync_removes_the_pin_when_the_approval_goes_and_keeps_it_when_the_broker_is_silent(broker, tmp_path):
    broker.ws("tool", "sync", "--no-install")
    SERVED["code"] = 503
    assert broker.ws("tool", "sync").returncode == 1
    assert (tmp_path / "conf.toml").exists()                      # an outage never drops tools
    SERVED.update(code=200, body={"policy": "v2", "tools": []})
    assert broker.ws("tool", "sync").returncode == 0
    assert not (tmp_path / "conf.toml").exists()


def test_sync_ignores_a_malformed_entry(broker, tmp_path):
    SERVED["body"] = {"policy": "v", "tools": [GH, {**AQ, "spec": "asdf:x/y"}, {**AQ, "version": "latest"}, {**AQ, "spec": "npm:$(id)"}]}
    r = broker.ws("tool", "sync", "--no-install")
    assert r.returncode == 0 and "ignored 3 malformed" in r.stderr
    assert "asdf" not in (tmp_path / "conf.toml").read_text() and "$(id)" not in (tmp_path / "conf.toml").read_text()


def test_the_renderer_is_the_engines(tmp_path):
    from terracotta_general.policy_tree.tools import mise_toml
    ws = load()
    for tools in ([], [AQ], [GH], [AQ, GH, {**AQ, "spec": "npm:pyright", "version": "1.1.414"}]):
        assert ws.render_tools(tools) == mise_toml(tools)


def test_install_takes_a_policy_name_and_refuses_an_unknown_one(broker, tmp_path):
    r = broker.ws("tool", "install", "shellcheck")
    assert r.returncode == 0, r.stderr
    assert "github:koalaman/shellcheck" in (tmp_path / "mise.calls").read_text() and (tmp_path / "conf.toml").exists()
    r = broker.ws("tool", "install", "nonsense")
    assert r.returncode == 3 and "ws tool request" in r.stderr


def policy_checkout(rig):
    bare, _ = rig.upstream("ta-policy", {"ENGINE_REF": "v0.2.5\n", "policy/repos/.gitkeep": ""})
    sh("git", "clone", "-q", str(bare), str(rig.root / "dev" / "ta-policy"), env=rig.env)
    rig.env["WS_POLICY_REPO"] = "octo/ta-policy"
    return rig.root / "dev" / "ta-policy"


def test_request_writes_a_valid_workspace_tool_document_on_a_branch(broker):
    from terracotta_general.policy_tree.models import WorkspaceTool
    d = policy_checkout(broker)
    r = broker.ws("tool", "request", "koalaman/shellcheck", "--version", "0.10", "--why", "lint\nthe supervisor scripts", "--project", "terracotta-army")
    assert broker.git(d, "symbolic-ref", "--short", "HEAD").strip() == "ta/workspace-tool-shellcheck", r.stderr
    text = (d / "policy/workspace-tools/shellcheck.yaml").read_text()
    assert text.startswith("# yaml-language-server: $schema=https://raw.githubusercontent.com/H3mul/terracotta-army/v0.2.5/schema/workspace-tool.schema.json")
    doc = yaml.safe_load(text)
    assert doc["pin"]["version"] == "0.10" and doc["metadata"]["annotations"]["why"] == "lint the supervisor scripts"  # a string, not the float 0.1
    WorkspaceTool.model_validate(doc)
    assert broker.git(d, "log", "-1", "--format=%s").strip() == "policy: workspace tool shellcheck 0.10"


def test_request_refuses_what_the_policy_would_refuse_and_asks_for_the_repo(broker):
    policy_checkout(broker)
    for bad in (["koalaman/shellcheck", "--version", "latest", "--why", "x"], ["shellcheck", "--version", "1", "--why", "x"],
                ["a/b", "--backend", "github", "--version", "1", "--why", "x"], ["a/b", "--backend", "asdf", "--version", "1", "--why", "x"]):
        r = broker.ws("tool", "request", *bad)
        assert r.returncode == 2 and "not a request the policy would accept" in r.stderr, bad
    broker.env.pop("WS_POLICY_REPO")
    r = broker.ws("tool", "request", "koalaman/shellcheck", "--version", "0.10.0", "--why", "x")
    assert r.returncode == 1 and "WS_POLICY_REPO" in r.stderr


def test_a_429_from_the_gate_shows_the_reason_and_when_it_ages_out(tmp_path):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(429)
            self.send_header("Retry-After", "5400")
            self.end_headers()
            self.wfile.write(b"push refused: daily push limit for this repo reached")

        do_GET = do_POST

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ws = load()
    tok = tmp_path / "tok"
    tok.write_text("t")
    os.environ["TG_TOKEN_FILE"] = str(tok)
    try:
        ws.GATE = f"http://127.0.0.1:{srv.server_port}"
        out = ws.gate_refusal("o/r")
    finally:
        os.environ.pop("TG_TOKEN_FILE")
        srv.shutdown()
    assert "daily push limit for this repo reached" in out and "1 h 30 min" in out

def test_repo_policy_words_and_the_digest_line():
    ws = load()
    o = {"member": True, "policy": "20261212.6", "read": {"enabled": True}, "notify": {"channel": "mem", "events": ["pr_open"]},
         "push": {"enabled": True, "allowed_refs": ["main", "ta/**"], "denied_refs": [], "paths": ["contributions/"], "allow_force": False,
                  "allow_delete": False, "per_repo_per_day": 24}}
    text = "\n".join(ws.policy_words("h3mul/claude-mem-store", o))
    assert "main, ta/**" in text and "contributions/" in text and "force-push: no" in text and "to mem" in text
    assert ws.policy_brief("h3mul/claude-mem-store", o) == "- h3mul/claude-mem-store: push main, ta/**; paths contributions/; force no, delete no; 24/day"
    assert "budget today: unknown" in text
    o["budget"] = {"counted": 7, "limit": 24, "remaining": 17, "resets_in": 3600}
    assert "budget today: 17 of 24 pushes left, the oldest counted push ages out in 60 min" in "\n".join(ws.policy_words("o/r", o))
    assert ws.policy_brief("o/r", o).endswith("force no, delete no; 17/24 pushes left")
    o["push"].update(enabled=False)
    assert ws.policy_brief("o/r", o) == "- o/r: no push"


def test_repo_policy_exit_codes(tmp_path):
    rig = Rig(tmp_path)
    assert rig.ws("repo", "policy", "--path", "x").returncode == 2        # --path needs --ref
    assert rig.ws("repo", "policy", "--all").returncode == 2              # --all needs --brief
    assert rig.ws("repo", "policy", "nope").returncode == 2               # not a checkout, not OWNER/REPO

def test_push_direct_refuses_without_an_agent_and_without_a_branch(tmp_path):
    rig = Rig(tmp_path)
    rig.env.pop("SSH_AUTH_SOCK", None)
    d = rig.root / "dev" / "app"
    d.mkdir()
    rig.git(d, "init", "-q")
    rig.git(d, "remote", "add", "origin", "https://github.com/o/app.git")
    rig.git(d, "commit", "--allow-empty", "-qm", "x")
    r = rig.ws("repo", "push", "--direct", cwd=d)  # on main, no branch named
    assert r.returncode == 2 and "name the branch" in r.stderr
    r = rig.ws("repo", "push", "--direct", "ta/x", cwd=d)
    assert r.returncode == 1 and "ssh -A" in r.stderr
    assert rig.ws("repo", "push", "ta/x", cwd=d).returncode == 2  # --direct is required
