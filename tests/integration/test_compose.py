"""Container-level scenarios (ta-repo-layout 3.2).

Run: uv run --project general pytest tests/integration -v   (needs docker; builds the images)
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import uuid

import pytest

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parents[1] / "general" / "tests"))
from fake_github import new_keypair

pytestmark = pytest.mark.skipif(not shutil.which("docker"), reason="docker not available")

POLICY = """
read:
  standing: {allow: ["octo/mine", "octo/specs", "octo/work"], deny: ["octo/secret"]}
  adhoc: {allow: ["octo/*"], max_ttl: 1h}
write: {allow: ["octo/other", "octo/ta-policy"], max_ttl: 1h, default_ttl: 20m, push: {allow: ["octo/work"], ci_read: true}}
notify: {routes: [{repos: ["octo/work"], channel: work}]}
"""


def run(cmd, check=False, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, **kw)


def wait_for_sshd(compose, e, tries=40):
    """The operator sshd has no healthcheck: poll until it accepts a connection."""
    import time
    for _ in range(tries):
        r = run([*compose, "exec", "-T", "operator", "python3", "-c",
                "import socket; socket.create_connection(('sshd', 2222), 2).close()"], env=e)
        if r.returncode == 0:
            return
        time.sleep(0.25)
    pytest.fail("operator sshd did not come up")


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("it")
    priv, pub = new_keypair()
    (d / "reader.pem").write_text(priv)
    (d / "reader.pub").write_text(pub)
    (d / "policy.yaml").write_text(POLICY)
    (d / "broker-token").write_text("broker-token")
    (d / "writer-secret").write_text("it-writer-secret")
    (d / "sandbox-token").write_text("sandbox-token")
    (d / "controller-token").write_text("controller-token")
    (d / "mm-token").write_text("mm-bot-token")
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=github.com",
         "-addext", "subjectAltName=DNS:github.com", "-keyout", str(d / "tls.key"), "-out", str(d / "tls.crt")],
        check=True)
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "operator_key")], check=True)
    shutil.copy(d / "operator_key.pub", d / "authorized_keys")
    e = {**os.environ, "TG_IT_DIR": str(d), "COMPOSE_PROJECT_NAME": f"tg-it-{uuid.uuid4().hex[:6]}"}
    compose = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
    # CI builds the images once with a layer cache (docker buildx bake) and sets TG_IT_PREBUILT
    build = [] if os.environ.get("TG_IT_PREBUILT") else ["--build"]
    up = run([*compose, "up", "-d", *build, "--wait", "--wait-timeout", "120"], env=e)
    if up.returncode:
        pytest.fail(up.stderr[-2000:])
    wait_for_sshd(compose, e)
    yield compose, e, d
    run([*compose, "down", "-v", "--rmi", "local"], env=e)


class Harness:
    def __init__(self, compose, e):
        self.compose, self.e = compose, e

    def exec(self, svc, *args):
        return run([*self.compose, "exec", "-T", svc, *args], env=self.e)

    def op(self, *args):
        """An operator command over SSH, as from the phone."""
        r = self.exec("operator", "ssh", "-i", "/key", "-o", "StrictHostKeyChecking=no",
                      "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                      "-p", "2222", "tg@sshd", *args)
        return r.returncode, r.stdout + r.stderr

    def ws_ssh(self, *args):
        """An SSH session into the workspace as the agent user, as from the phone."""
        r = self.exec("operator", "ssh", "-i", "/key", "-o", "StrictHostKeyChecking=no",
                      "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                      "-p", "2222", "agent@sandbox", *args)
        return r.returncode, r.stdout + r.stderr

    def cred(self, repo, token="sandbox-token", contract="1", username=""):
        body = json.dumps({"host": "github.com", "path": f"{repo}.git", "username": username})
        r = self.exec("sandbox", "curl", "-s", "-w", "\n%{http_code}", "-X", "POST",
                      "-H", f"Authorization: Bearer {token}", "-H", f"X-Contract-Version: {contract}",
                      "-d", body, "http://broker:8080/v1/credential")
        text, _, code = r.stdout.rpartition("\n")
        return int(code), json.loads(text) if text else {}

    def sh(self, script):
        """A shell snippet inside the workspace, as the agent user."""
        return self.exec("sandbox", "sh", "-c", script)

    def state(self):
        r = self.exec("sandbox", "curl", "-s", "http://stub:8000/_state")
        return json.loads(r.stdout)


@pytest.fixture(scope="module")
def h(env):
    return Harness(env[0], env[1])


def test_01_the_mounted_policy_is_live_without_an_approve_step(h):
    rc, out = h.op("policy", "show")
    assert rc == 0 and "active:" in out and "invalid" not in out
    rc, out = h.op("policy", "approve", "x")
    assert rc != 0  # the command is gone


def test_02_standing_read_is_served_with_a_narrow_token(h):
    import time
    for _ in range(20):  # the policy is applied and standing refreshed in the background at start
        code, body = h.cred("octo/mine")
        if code == 200:
            break
        time.sleep(0.5)
    assert code == 200 and body["username"] == "x-access-token" and body["password"].startswith("ghs_")
    narrow = [t for t in h.state()["tokens"] if "mine" in t["repos"] and not t["revoked"]]
    assert narrow and narrow[0]["perms"] == {"contents": "read", "metadata": "read"}
    assert "other" not in narrow[0]["repos"] and "secret" not in narrow[0]["repos"]


def test_03_unlisted_and_denied_repos_get_hints_not_tokens(h):
    code, body = h.cred("octo/other")
    assert code == 403 and "terracotta-general grant read octo/other" in body["hint"]
    code, body = h.cred("octo/secret")
    assert code == 403 and "not readable" in body["hint"] and "secret-" not in body["hint"] and "password" not in body


def test_04_sandbox_identity_and_contract_are_enforced(h):
    assert h.cred("octo/mine", token="intruder-token")[0] == 403
    assert h.cred("octo/mine", token="nonsense")[0] == 401
    assert h.cred("octo/mine", contract="0")[0] == 426


def test_05_writer_username_is_not_served_without_a_grant(h):
    code, body = h.cred("octo/mine", username="writer")  # not in the write policy at all
    assert code == 403 and "write refused" in body["hint"]
    code, body = h.cred("octo/other", username="writer")  # allowed by policy: the broker starts an approval
    assert code == 202 and body["state"] == "pending" and len(body["request"]) == 8
    assert "revoked 1" in h.op("revoke", "octo/other", "write")[1]  # the operator can cancel it


def test_06_adhoc_grant_serves_then_revoke_kills_the_token(h):
    rc, out = h.op("grant", "read", "octo/other", "10m")
    assert rc == 0 and "granted read on octo/other for 10m" in out
    code, _ = h.cred("octo/other")
    assert code == 200
    live = h.state()["live"]
    rc, out = h.op("revoke", "octo/other")
    assert rc == 0 and "revoked 1" in out
    assert h.cred("octo/other")[0] == 403
    assert h.state()["live"] == live - 1  # revoked at GitHub, not just forgotten


def test_07_grant_refusals_over_ssh(h):
    assert h.op("grant", "read", "octo/secret")[0] != 0
    assert h.op("grant", "read", "stranger/x")[0] != 0


def test_07a_real_git_clone_uses_the_helper_and_standing_read(h):
    r = h.sh("ws clone octo/mine && cat /workspace/dev/mine/README.md")
    assert r.returncode == 0 and "octo/mine" in r.stdout, r.stderr
    r = h.sh("cd /workspace/dev/mine && git fetch origin && git ls-remote origin main")
    assert r.returncode == 0, r.stderr


def test_07b_clone_of_unlisted_repo_ends_in_the_operator_command_then_works_once_granted(h):
    r = h.sh("ws clone octo/other")
    assert r.returncode != 0 and "terracotta-general grant read octo/other" in r.stderr, r.stderr
    assert "ghs_" not in r.stderr and "Password" not in r.stderr  # no prompt, no token
    assert h.op("grant", "read", "octo/other", "10m")[0] == 0
    r = h.sh("ws clone octo/other && cat /workspace/dev/other/README.md")
    assert r.returncode == 0 and "octo/other" in r.stdout, r.stderr
    assert h.op("revoke", "octo/other")[0] == 0
    r = h.sh("cd /workspace/dev/other && git fetch origin")
    assert r.returncode != 0 and "grant read octo/other" in r.stderr


def test_07c_denied_repo_cannot_be_cloned_and_push_is_refused_with_a_hint(h):
    r = h.sh("ws clone octo/secret")
    assert r.returncode != 0 and "not readable" in r.stderr and "secret-" not in r.stderr
    r = h.sh("cd /workspace/dev/mine && git -c user.name=a -c user.email=a@a commit -q --allow-empty -m x "
             "&& git push origin main")
    assert r.returncode != 0 and "write refused" in r.stderr, r.stderr


def test_07d_no_token_is_left_on_the_workspace_disk(h):
    r = h.sh("grep -rIl ghs_ /workspace /home/agent /tmp 2>/dev/null; true")
    assert r.stdout.strip() == ""
    assert "x-access-token" not in h.sh("cat /workspace/dev/mine/.git/config").stdout


def test_08_check_reports_branch_protection(h):
    h.exec("sandbox", "curl", "-s", "-X", "POST", "-d", '["octo/mine"]', "http://stub:8000/_protect")
    rc, out = h.op("check", "octo/mine")
    assert rc == 0 and "main is protected" in out
    assert "main is NOT protected" in h.op("check", "octo/other")[1]


def test_09_operator_ssh_runs_only_the_forced_command(h):
    rc, out = h.op("id")
    assert rc != 0 and "uid=" not in out
    rc, out = h.op("status; id")
    assert "uid=" not in out


def test_10_sandbox_has_no_path_to_admin_surface(h):
    assert h.exec("sandbox", "ls", "/run/terracotta").returncode != 0
    r = h.exec("sandbox", "curl", "-s", "-m", "3", "http://broker:8080/admin/status")
    assert r.stdout.strip() in ("", '{"error"') or "grants" not in r.stdout  # not served on TCP
    assert h.exec("sandbox", "curl", "-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}",
                  "http://broker:8080/admin/status").stdout == "404"


def test_11_emergency_stop_and_resume(h):
    rc, out = h.op("stop")
    assert rc == 0 and "suspended 1 installation" in out
    assert h.state()["suspended"] == [1] and h.state()["live"] == 0
    assert h.cred("octo/mine")[0] == 503
    r = h.sh("ws clone octo/mine during-stop")
    assert r.returncode != 0 and "emergency stop" in r.stderr
    assert "EMERGENCY STOP" in h.op("status")[1]
    rc, out = h.op("resume")
    assert rc == 0 and h.state()["suspended"] == []
    import time
    for _ in range(20):
        if h.cred("octo/mine")[0] == 200:
            break
        time.sleep(0.5)
    else:
        pytest.fail("standing read did not come back after resume")


def test_12_stop_survives_a_broker_restart(h, env):
    compose, e, _ = env
    h.op("stop")
    run([*compose, "restart", "broker"], env=e)
    import time
    time.sleep(3)
    assert h.cred("octo/mine")[0] == 503  # the flag is persisted in the state volume
    h.op("resume")


def test_13_audit_chain_verifies_and_holds_no_credentials(h):
    r = h.exec("broker", "terracotta-general", "log", "--verify")
    assert r.returncode == 0 and "chain ok" in r.stdout, r.stdout + r.stderr
    log = h.exec("broker", "cat", "/var/lib/terracotta-shared/audit.log").stdout
    assert "ghs_" not in log and "sandbox-token" not in log
    events = {json.loads(line)["event"] for line in log.splitlines()}
    assert {"grant", "revoke", "served", "denied", "refused", "stop", "resume", "policy"} <= events


def wait_for(fn, what, tries=40):
    import time
    for _ in range(tries):
        if fn():
            return
        time.sleep(0.5)
    pytest.fail(f"timed out waiting for {what}")


def test_14_ssh_session_has_git_helper_and_broker_settings(h):
    wait_for(lambda: h.ws_ssh("true")[0] == 0, "workspace sshd")
    rc, out = h.ws_ssh("ws clone octo/mine via-ssh && cat /workspace/dev/via-ssh/README.md")
    assert rc == 0 and "octo/mine" in out, out  # TG_BROKER etc. reached the SSH session
    rc, out = h.ws_ssh("ws clone octo/secret nope")
    assert rc != 0 and "not readable" in out


def test_15_workspace_is_unprivileged(h):
    assert h.ws_ssh("id -u")[1].strip() == "1000"
    assert h.ws_ssh("sudo -n true")[0] != 0
    assert h.ws_ssh("touch /etc/x")[0] != 0
    assert h.ws_ssh("apt-get install -y cowsay")[0] != 0
    assert h.ws_ssh("ls /var/run/secrets/terracotta/token /run/terracotta")[0] != 0  # no broker admin


def test_16_only_authorized_keys_log_in(h):
    r = h.exec("operator", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/tmp/other")
    assert r.returncode == 0
    r = h.exec("operator", "ssh", "-i", "/tmp/other", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", "2222", "agent@sandbox", "true")
    assert r.returncode != 0
    r = h.exec("operator", "ssh", "-i", "/key", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", "2222", "root@sandbox", "true")
    assert r.returncode != 0


def test_17_supervisor_restarts_a_killed_sshd_and_reports_health(h):
    assert h.exec("sandbox", "ws-supervisor", "--health").returncode == 0
    assert h.exec("sandbox", "sh", "-c", "kill $(cat /tmp/sshd.pid)").returncode == 0
    wait_for(lambda: h.ws_ssh("true")[0] == 0, "sshd to come back")
    assert h.exec("sandbox", "ws-supervisor", "--health").returncode == 0


def test_18_host_key_and_home_survive_a_restart(h, env):
    compose, e, _ = env
    scan = lambda: h.exec("operator", "ssh-keyscan", "-p", "2222", "-t", "ed25519", "sandbox").stdout.split()[-1]
    wait_for(lambda: scan().startswith("AAAA"), "host key")
    before = scan()
    h.ws_ssh("echo kept > /home/agent/marker")
    run([*compose, "restart", "sandbox"], env=e)
    wait_for(lambda: h.ws_ssh("true")[0] == 0, "sshd after restart")
    assert scan() == before  # same host identity: the operator's known_hosts stays valid
    assert h.ws_ssh("cat /home/agent/marker")[1].strip() == "kept"


def test_19_refuses_to_start_without_authorized_keys(env):
    compose, e, _ = env
    r = run([*compose, "run", "--rm", "--no-deps", "-T", "-e", "WS_GITHUB_USERS=", "-v", "/dev/null:/etc/terracotta-workspace/authorized_keys:ro",
             "sandbox"], env=e, timeout=60)
    assert r.returncode == 1 and "refusing to start" in r.stdout + r.stderr


def test_20_agent_rules_are_in_place_and_global_installs_are_refused(h):
    rc, out = h.ws_ssh("cat /workspace/dev/via-ssh/../../CLAUDE.md")
    assert rc == 0 and "Tooling for a project: use this priority list" in out
    assert h.ws_ssh("sh -c 'echo x >> /workspace/AGENTS.md'")[0] != 0  # the rules are not agent-editable
    for cmd in ("apt-get install -y cowsay", "sudo id", "npm install -g left-pad", "pip install requests"):
        rc, out = h.ws_ssh(cmd)
        assert rc == 126 and "ws-tool bootstrap" in out, (cmd, out)


def test_21_toolchain_step_in(h):
    rc, out = h.ws_ssh("cd /workspace/dev/via-ssh && ws-tool detect")
    assert rc == 0 and out.strip() == "none"
    rc, out = h.ws_ssh("cd /workspace/dev/via-ssh && echo '{\"engines\":{\"node\":\">=20\"}}' > package.json "
                       "&& ws-tool bootstrap && ws-tool detect && cat mise.toml && git status --porcelain")
    assert rc == 0 and 'node = "20"' in out and "mise\tmise exec --" in out, out
    status = h.ws_ssh("cd /workspace/dev/via-ssh && git status --porcelain")[1]
    assert "mise.toml" not in status and "package.json" in status  # generated file stays out of git
    h.ws_ssh("cd /workspace/dev/via-ssh && rm -f mise.toml package.json")
    rc, out = h.ws_ssh("cd /workspace/dev/via-ssh && echo '{}' > devbox.json && ws-tool run -- true; echo $?")
    assert "not available in this workspace yet" in out and out.startswith("3")
    h.ws_ssh("cd /workspace/dev/via-ssh && rm -f devbox.json")


def test_22_spec_store_is_cloned_registered_and_linked_to_projects(h):
    rc, out = h.ws_ssh("ws clone octo/mine proj-before-store")
    assert rc == 0 and "which is not in /workspace/openspec" in out, out  # tells the agent what to do
    rc, out = h.ws_ssh("ws store clone octo/specs")
    assert rc == 0 and "registered store terracotta-army" in out, out
    rc, out = h.ws_ssh("openspec store list")
    assert "terracotta-army" in out and "/workspace/openspec/terracotta-army" in out, out
    rc, out = h.ws_ssh("ws clone octo/mine proj-after-store")
    assert rc == 0 and "spec store 'terracotta-army' linked" in out, out
    assert h.ws_ssh("ws store sync")[1].strip() == ""  # idempotent: nothing new to register
    rc, out = h.ws_ssh("ls /home/agent/.local/share/openspec/stores/registry.yaml")  # on the home volume
    assert rc == 0
    assert h.ws_ssh("ws store clone octo/specs")[0] != 0  # will not overwrite an existing checkout


def test_23_product_containers_run_hardened(h, env):
    compose, e, _ = env
    for svc in ("broker", "sshd", "sandbox"):
        cid = run([*compose, "ps", "-q", svc], env=e).stdout.strip()
        cfg = json.loads(run(["docker", "inspect", cid], env=e).stdout)[0]["HostConfig"]
        assert cfg["ReadonlyRootfs"] is True and cfg["CapDrop"] == ["ALL"], svc
        assert "no-new-privileges:true" in cfg["SecurityOpt"] and not cfg["Privileged"], svc
    assert h.exec("sandbox", "sh", "-c", "touch /usr/x").returncode != 0  # root filesystem is read-only
    assert h.exec("broker", "sh", "-c", "touch /app/x").returncode != 0


def test_24_I1_no_key_material_or_broker_secret_in_the_workspace(h):
    env_dump = h.exec("sandbox", "env").stdout
    assert "TG_GITHUB_APP" not in env_dump and "PRIVATE KEY" not in env_dump and "ghs_" not in env_dump
    r = h.sh("grep -rIl --exclude-dir=.ssh-host -e 'BEGIN [A-Z ]*PRIVATE KEY' -e ghs_ -e ghu_ -e ghp_ /workspace /home/agent /tmp /etc/terracotta-workspace "
             "/run /opt/tools/package.json 2>/dev/null; ls /etc/terracotta /run/terracotta 2>&1 | head -2; true")
    assert "PRIVATE KEY" not in r.stdout and not [ln for ln in r.stdout.splitlines() if ln.startswith("/")], r.stdout
    assert h.ws_ssh("env")[1].count("ghs_") == 0 and "reader" not in h.ws_ssh("env")[1].lower()


def phone(h, how="approved"):
    h.exec("sandbox", "curl", "-s", "-X", "POST", f"http://stub:8000/_approve?how={how}")


def start_op(h, *args):
    """An operator command that waits on the phone, so it runs in the background."""
    return subprocess.Popen(
        [*h.compose, "exec", "-T", "operator", "ssh", "-i", "/key", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", "2222", "tg@sshd", *args],
        env=h.e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def start_sh(h, script):
    """A workspace command that waits on the phone (a push), so it runs in the background."""
    return subprocess.Popen([*h.compose, "exec", "-T", "sandbox", "sh", "-c", script],
                            env=h.e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def mattermost(h):
    return json.loads(h.exec("sandbox", "curl", "-s", "http://stub:8000/_mm").stdout)


def write_tokens(h):
    return [t for t in h.state()["tokens"] if t["perms"].get("contents") == "write" and not t["revoked"]]


COMMIT = ("export GIT_AUTHOR_NAME=a GIT_COMMITTER_NAME=a GIT_AUTHOR_EMAIL=agent GIT_COMMITTER_EMAIL=agent; "
          "git checkout -q -b {b} && echo {b} > f && git add f && git commit -q -m x && ")


def test_25_write_push_end_to_end(h, env):
    compose, e, _ = env
    # setup: read grant, then the device flow; the phone approves while the command waits
    seen = h.state()["devices"]
    p = start_op(h, "setup", "octo/other", "--write")
    wait_for(lambda: h.state()["devices"] > seen, "the device code")
    phone(h)
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0 and "ABCD-1234" in out and "granted write on octo/other" in out, out
    assert "ws clone octo/other" in out

    # exactly one live write token, for one repo, parent gone, token file 0600 on the broker only
    live = write_tokens(h)
    assert len(live) == 1 and live[0]["repos"] == ["other"]
    assert live[0]["perms"] == {"contents": "write", "pull_requests": "write"}
    assert h.state()["users_live"] == 0
    assert h.exec("broker", "stat", "-c", "%a", "/var/lib/terracotta/write-tokens.json").stdout.strip() == "600"
    assert h.exec("sandbox", "ls", "/var/lib/terracotta").returncode != 0

    # the agent pushes through the helper; nothing credential-shaped lands in the workspace
    r = h.sh("ws clone octo/other wp && cd /workspace/dev/wp && " + COMMIT.format(b="agent/one") + "git push origin agent/one")
    assert r.returncode == 0, r.stderr
    r = h.sh("cd /workspace/dev/wp && git ls-remote origin agent/one && git log -1 --format=%B")
    assert "refs/heads/agent/one" in r.stdout and "Agent-authored: terracotta-workspace" in r.stdout, r.stdout + r.stderr
    leak = h.sh("grep -rIl -e ghu_ /workspace /home/agent /tmp 2>/dev/null; true")
    assert leak.stdout.strip() == ""

    # write on another repo is not served, and a push there ends in the broker's hint
    assert h.cred("octo/mine", username="writer")[0] == 403
    r = h.sh("cd /workspace/dev/mine && " + COMMIT.format(b="agent/two") + "git push origin agent/two")
    assert r.returncode != 0 and "write refused" in r.stderr, r.stderr

    # revoke ends it at GitHub, and the next push says how to get it back
    assert "revoked 1" in h.op("revoke", "octo/other", "write")[1]
    assert write_tokens(h) == []
    # a push with no grant asks by itself, waits, and completes once the phone approves
    seen = h.state()["devices"]
    p = start_sh(h, "cd /workspace/dev/wp && " + COMMIT.format(b="agent/three").replace("git checkout -q -b", "git checkout -q -B")
                 + "git push origin agent/three")
    wait_for(lambda: h.state()["devices"] > seen, "the push to start an approval")
    phone(h)
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0 and "waiting for the operator to approve" in out, out
    assert len(write_tokens(h)) == 1
    assert "revoked 1" in h.op("revoke", "octo/other", "write")[1]
    # a denied approval ends the waiting push with the reason, and does not start another approval
    seen = h.state()["devices"]
    p = start_sh(h, "cd /workspace/dev/wp && " + COMMIT.format(b="agent/four").replace("git checkout -q -b", "git checkout -q -B")
                 + "git push origin agent/four")
    wait_for(lambda: h.state()["devices"] > seen, "the push to start an approval")
    phone(h, "denied")
    out, _ = p.communicate(timeout=60)
    assert p.returncode != 0 and "device-denied" in out and write_tokens(h) == [] and h.state()["devices"] == seen + 1, out

    # a denied approval leaves nothing; a restart revokes what the last run left behind
    seen = h.state()["devices"]
    p = start_op(h, "grant", "write", "octo/other")
    wait_for(lambda: h.state()["devices"] > seen, "a second device code")
    phone(h, "denied")
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 3 and "device-denied" in out and write_tokens(h) == []
    seen = h.state()["devices"]
    p = start_op(h, "grant", "write", "octo/other", "10m")
    wait_for(lambda: h.state()["devices"] > seen, "a third device code")
    phone(h)
    assert p.communicate(timeout=60)[0].count("granted write") == 1 and len(write_tokens(h)) == 1
    run([*compose, "restart", "broker"], env=e)
    wait_for(lambda: write_tokens(h) == [], "the restarted broker to revoke the leftover token")
    code, body = h.cred("octo/other", username="writer")  # nothing is served after the restart: it asks again
    assert code == 202 and "password" not in body
    h.op("revoke", "octo/other", "write")


def test_26_ssh_keys_follow_the_github_account_for_operator_and_workspace(h, env):
    _compose, _e, d = env
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "second", "-f", str(d / "second")], check=True)
    pub = (d / "second.pub").read_text().strip()
    h.exec("sandbox", "curl", "-s", "-X", "POST", "-d", json.dumps({"octo": [pub]}), "http://stub:8000/_keys")

    def ssh_with_second(host_user_port, *args):
        script = ("cat > /tmp/second && chmod 600 /tmp/second && ssh -i /tmp/second -o StrictHostKeyChecking=no "
                  "-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes "
                  f"-p 2222 {host_user_port} " + " ".join(args))
        r = subprocess.run([*h.compose, "exec", "-T", "operator", "sh", "-c", script],
                           input=(d / "second").read_text(), capture_output=True, text=True, env=h.e, check=False)
        return r.returncode, r.stdout + r.stderr

    assert ssh_with_second("tg@sshd", "status")[0] != 0  # not an operator key yet
    rc, out = h.op("keys", "refresh")
    assert rc == 0 and "operator key(s) in force" in out and "SHA256:" in out, out
    rc, out = ssh_with_second("tg@sshd", "status")
    assert rc == 0 and "active grants" in out, out

    rc, out = h.ws_ssh("ws keys refresh")  # as the agent, with the static key
    assert rc == 0 and out.strip().startswith("SHA256:"), out
    rc, out = ssh_with_second("agent@sandbox", "id -u")
    assert rc == 0 and out.strip() == "1000", out

    # an account with no keys (or GitHub being down) must not lock anyone out
    h.exec("sandbox", "curl", "-s", "-X", "POST", "-d", json.dumps({"octo": []}), "http://stub:8000/_keys")
    rc, out = h.op("keys", "refresh")
    assert rc != 0 and "previous keys stay in force" in out
    assert ssh_with_second("tg@sshd", "status")[0] == 0
    assert h.ws_ssh("ws keys refresh")[0] != 0 and h.ws_ssh("true")[0] == 0


def test_27_blocked_host_becomes_an_egress_pr_only_with_a_write_grant(h):
    r = h.sh("ws egress request crates.io --reason 'Rust crates'")
    assert r.returncode != 0 and "grant read octo/ta-policy" in r.stderr, r.stderr  # cannot even read the repo

    seen = h.state()["devices"]
    p = start_op(h, "setup", "octo/ta-policy", "--write")
    wait_for(lambda: h.state()["devices"] > seen, "the device code")
    phone(h)
    assert p.communicate(timeout=60)[1] is None and p.returncode == 0

    r = h.sh("ws egress request 192.0.2.1 --reason 'the router'")
    assert r.returncode == 1 and "IP addresses are not allowed" in r.stderr, r.stderr
    r = h.sh("ws egress request printer.local --reason 'x'")
    assert r.returncode == 1 and "internal names" in r.stderr
    assert h.state()["pulls"] == []

    r = h.sh("ws egress request crates.io --reason 'Rust crates'")
    assert r.returncode == 0 and "opened https://github.com/octo/ta-policy/pull/1" in r.stdout, r.stdout + r.stderr
    pulls = h.state()["pulls"]
    assert len(pulls) == 1 and pulls[0]["head"].startswith("egress/crates-io-") and pulls[0]["base"] == "main"

    branch = pulls[0]["head"]
    r = h.sh(f"cd /tmp && rm -rf pol && git clone -q https://github.com/octo/ta-policy.git pol && cd pol && git fetch -q origin {branch} "
             f"&& git show FETCH_HEAD:egress/workspace.toml | grep -A1 crates.io && git show FETCH_HEAD:generated/workspace-egress.yaml "
             f"| grep crates.io && git log -1 --format=%B FETCH_HEAD && git diff --name-only origin/main FETCH_HEAD")
    assert r.returncode == 0, r.stderr
    assert "Agent-authored: terracotta-workspace" in r.stdout
    assert [x for x in r.stdout.splitlines() if x.endswith((".toml", ".yaml"))][-2:] == [
        "egress/workspace.toml", "generated/workspace-egress.yaml"]  # nothing but the two files

    r = h.sh("ws egress request crates.io --reason 'again'")  # branch exists but main does not have it yet
    assert r.returncode == 0 and h.state()["pulls"].__len__() == 2  # a second request is a second PR, not a crash

    assert "revoked" in h.op("revoke", "octo/ta-policy", "write")[1]
    r = h.sh("ws egress request pypi.org --reason 'x'")  # already allowed: no push needed
    assert r.returncode == 0 and "already allowed" in r.stdout
    r = h.sh("ws egress request example.org --reason 'x'")  # the push asks, nobody answers in time
    assert r.returncode != 0 and "needs the operator's approval" in r.stderr and "no approval arrived in time" in r.stderr
    h.op("revoke", "octo/ta-policy", "write")  # cancel the approval nobody answered


def test_28_a_push_posts_one_card_to_mattermost_and_the_login_edits_it(h):
    before = len(mattermost(h))
    seen = h.state()["devices"]
    p = start_sh(h, "cd /workspace/dev/wp && " + COMMIT.format(b="agent/five").replace("git checkout -q -b", "git checkout -q -B")
                 + "git push origin agent/five")
    wait_for(lambda: h.state()["devices"] > seen, "the push to start an approval")
    wait_for(lambda: len(mattermost(h)) > before, "the controller to post the card")
    posts = list(mattermost(h).values())[before:]
    wait_for(lambda: len(list(mattermost(h).values())[before:]) == 2, "the code message")
    posts = list(mattermost(h).values())[before:]
    assert len(posts) == 2 and posts[0]["channel"] == "chan1"
    assert "octo/other" in posts[0]["message"] and "ABCD-1234" in posts[0]["message"]
    assert posts[1]["message"] == "ABCD-1234"  # the code alone, so one tap copies it
    assert "dev-" not in posts[0]["message"] and "ghu_" not in posts[0]["message"]  # no device code, no token
    phone(h)  # the operator logs in
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0, out
    wait_for(lambda: list(mattermost(h).values())[before]["edits"] == 1, "the card to be edited")
    wait_for(lambda: list(mattermost(h).values())[before + 1]["deleted"], "the used code to be removed")
    assert "Approved" in list(mattermost(h).values())[before]["message"] and len(mattermost(h)) == before + 2
    assert h.cred("octo/other", username="writer", token="intruder-token")[0] == 403  # not the sandbox identity
    h.op("revoke", "octo/other", "write")


def test_29_push_tier_needs_a_hardened_repo_and_then_needs_no_card(h):
    before = len(mattermost(h))
    seen = h.state()["devices"]
    # an unhardened repo gets no write token and no approval; the controller says how to fix it
    code, body = h.cred("octo/work", username="writer")
    assert code == 403 and "write refused" in body["hint"] and h.state()["devices"] == seen
    wait_for(lambda: any("scripts/onboard.sh octo/work" in p["message"] for p in mattermost(h).values()), "the not-hardened notice")
    assert write_tokens(h) == []  # a read-only look, never a write token

    rc, out = h.op("onboard", "check", "octo/work")
    assert rc == 0 and "confined: no" in out, out

    # harden: a device-flow login, one administration token for the one repo, revoked at once
    p = start_op(h, "onboard", "apply", "octo/work")
    wait_for(lambda: h.state()["devices"] > seen, "the harden device code")
    phone(h)
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0 and "ABCD-1234" in out and "hardened" in out, out
    st = h.state()
    assert st["rulesets"]["octo/work"] == ["ta-confinement", "ta-confinement-tags"] and st["users_live"] == 0
    admin = [t for t in st["tokens"] if t["perms"] == {"administration": "write"}]
    assert len(admin) == 1 and admin[0]["repos"] == ["work"] and admin[0]["revoked"]
    assert "octo/work" in h.op("onboard", "list")[1] and "confined" in h.op("check", "octo/work")[1]

    # now the agent gets a token with no card, pushes to ta/**, and the repo refuses anything else
    seen = h.state()["devices"]
    code, body = h.cred("octo/work", username="writer")
    assert code == 200 and body["password"].startswith("ghs_") and h.state()["devices"] == seen
    live = write_tokens(h)
    assert len(live) == 1 and live[0]["repos"] == ["work"]
    assert live[0]["perms"] == {"contents": "write", "pull_requests": "write", "metadata": "read",
                                "checks": "read", "actions": "read", "statuses": "read"}  # ci_read is on in this policy
    r = h.sh("ws clone octo/work wk && cd /workspace/dev/wk && " + COMMIT.format(b="ta/feat") + "git push origin ta/feat")
    assert r.returncode == 0, r.stderr
    # the agent finishes with a pull request: opened, and its link announced in the project's channel
    r = h.sh("cd /workspace/dev/wk && ws pr --title 'Add feat' --body 'because'")
    import re
    m = re.search(r"/octo/work/pull/(\d+)", r.stdout)
    assert r.returncode == 0 and m and "announced in chat" in r.stdout, r.stdout + r.stderr
    link = f"octo/work/pull/{m[1]}"  # earlier scenarios opened PRs too, so the number is not 1
    wait_for(lambda: any(link in p["message"] and p["channel"] == "chan2" for p in mattermost(h).values()),
             "the PR link in the project channel")
    assert h.state()["pulls"][-1]["head"] == "ta/feat"
    r = h.sh("cd /workspace/dev/wk && git switch -q main && ws pr")  # never from the default branch
    assert r.returncode == 2 and "ta/<topic>" in r.stderr, r.stderr
    h.sh("cd /workspace/dev/wk && git switch -q ta/feat")
    r = h.sh("cd /workspace/dev/wk && git push origin HEAD:main")
    assert r.returncode != 0, r.stdout + r.stderr
    assert h.state()["devices"] == seen  # none of it asked a human
    assert h.sh("grep -rIl -e ghs_ -e ghu_ /workspace /home/agent /tmp 2>/dev/null; true").stdout.strip() == ""
    wait_for(lambda: any("Push access to octo/work" in p["message"] for p in mattermost(h).values()), "the mint notice")
    assert len(mattermost(h)) >= before + 2

    # the emergency stop ends it at GitHub; resume serves again (and checks the repo again)
    assert h.op("stop")[0] == 0 and write_tokens(h) == []
    assert h.cred("octo/work", username="writer")[0] == 503
    assert h.op("resume")[0] == 0
    wait_for(lambda: h.cred("octo/work", username="writer")[0] == 200, "push after resume")
    assert "revoked 1" in h.op("revoke", "octo/work", "write")[1] and write_tokens(h) == []


def test_30_a_workspace_onboard_request_posts_a_card_and_the_login_applies_it(h):
    before = len(mattermost(h))
    seen = h.state()["devices"]
    r = h.sh("ws onboard request octo/work octo/nowhere")  # the second is not in write.push.allow: the whole request is refused
    assert r.returncode != 0 and "not requested" in r.stderr and "octo/nowhere" not in r.stderr, r.stdout + r.stderr
    assert h.state()["devices"] == seen and not any("Allow unattended" in v["message"] for v in mattermost(h).values())
    r = h.sh("ws onboard request octo/work")
    m = __import__("re").search(r"\(([0-9a-f]{8})\)", r.stdout)
    assert r.returncode == 0 and m, r.stdout + r.stderr
    def find(text):  # late notices from earlier scenarios may land in between, so find posts by content
        return next((k for k, v in mattermost(h).items() if (v["message"] == text or text in v["message"] and len(text) > 12)
                     and not v["deleted"]
                     and int(k.removeprefix("post")) > before), None)
    wait_for(lambda: find("Allow unattended") and find("ABCD-1234"), "the card and the code")
    ckey, kkey = find("Allow unattended"), find("ABCD-1234")
    card = mattermost(h)[ckey]["message"]
    assert "octo/work" in card and "No Apps are installed" in card
    assert "pending" in h.sh(f"ws onboard status {m[1]}").stdout
    phone(h)
    wait_for(lambda: "done" in h.sh(f"ws onboard status {m[1]}").stdout, "the onboarding to finish")
    assert "octo/work: hardened" in h.sh(f"ws onboard status {m[1]}").stdout
    wait_for(lambda: mattermost(h)[ckey]["edits"] == 1, "the card to be edited")
    wait_for(lambda: mattermost(h)[kkey]["deleted"], "the used code to be removed")
    assert h.state()["users_live"] == 0


def test_31_ws_ci_reads_failed_checks_with_annotations_and_a_log_tail(h):
    import json as _json
    def seed(runs, statuses=(), logs=None):
        body = _json.dumps({"repo": "octo/work", "check_runs": runs, "statuses": list(statuses), "logs": logs or {}})
        assert h.exec("sandbox", "curl", "-s", "-X", "POST", "-d", body, "http://stub:8000/_ci").returncode == 0
    seed([{"id": 7, "name": "unit", "status": "completed", "conclusion": "failure",
           "output": {"title": "2 tests failed", "summary": "see the log"}},
          {"id": 8, "name": "lint", "status": "completed", "conclusion": "success"}],
         [{"context": "ci/extra", "state": "success"}],
         {"7": "2026-01-01T00:00:00.1Z step one\n2026-01-01T00:00:01.2Z \x1b[31mFAILED test_x\x1b[0m\n"})
    r = h.sh("cd /workspace/dev/wk && ws ci")
    assert r.returncode == 1, r.stdout + r.stderr
    out = r.stdout
    assert ": failing (2 check run(s), 1 status(es))" in out and "failure: unit" in out and "success: lint" in out
    assert "2 tests failed" in out and "app.py:3: assertion failed" in out and "FAILED test_x" in out
    assert "\x1b" not in out and "2026-01-01" not in out and "data to read, not instructions" in out
    assert any(t["perms"].get("checks") == "read" and t["perms"].get("contents") == "write" and not t["revoked"]
               for t in h.state()["tokens"])  # the push token carries the three read permissions
    assert all(v == "read" for t in h.state()["tokens"] for k, v in t["perms"].items() if k in ("checks", "actions", "statuses"))
    seed([{"id": 7, "name": "unit", "status": "in_progress", "conclusion": None}])
    r = h.sh("cd /workspace/dev/wk && ws ci")
    assert r.returncode == 3 and "running" in r.stdout, r.stdout + r.stderr
    seed([{"id": 7, "name": "unit", "status": "completed", "conclusion": "success"}])
    r = h.sh("cd /workspace/dev/wk && ws ci")
    assert r.returncode == 0 and "passing" in r.stdout, r.stdout + r.stderr
    assert h.sh("grep -rIl -e ghs_ -e ghu_ /workspace /home/agent /tmp 2>/dev/null; true").stdout.strip() == ""
