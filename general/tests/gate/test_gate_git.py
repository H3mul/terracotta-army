"""Validation schemes against real git (G14). Each test says which rule or event it covers."""

import os

import pytest

from terracotta_general.gate.validator import RULES

from .conftest import git


@pytest.mark.covers(*RULES, case="accept")
@pytest.mark.covers("gate-push")
def test_accepts_a_new_ta_branch(gate):
    sha = gate.commit(gate.ws)
    r = gate.push("HEAD:refs/heads/ta/x")
    assert r.returncode == 0, r.stderr
    assert gate.up_ref("refs/heads/ta/x") == sha
    (rec,) = gate.events("gate-push")
    assert (rec["repo"], rec["ref"], rec["new"]) == ("octo/spec", "refs/heads/ta/x", sha)
    assert gate.app.minted[-1]["perms"]["contents"] == "write" and gate.app.revoked >= 2   # one token per upstream operation, each revoked


def test_fast_forward_force_and_delete(gate):
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0                      # fast-forward
    git("reset", "-q", "--hard", "HEAD~2", cwd=gate.ws)
    gate.commit(gate.ws, text="other")
    assert gate.push("HEAD:refs/heads/ta/x", "--force").returncode == 0           # force-push
    d = gate.push(":refs/heads/ta/x")
    assert d.returncode == 0, d.stderr + str(gate.events())
    assert gate.up_ref("refs/heads/ta/x") is None
    assert [r["event"] for r in gate.records()].count("gate-push") == 4


@pytest.mark.parametrize("refspec,rule", [
    pytest.param("HEAD:refs/heads/main", "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
    pytest.param("HEAD:refs/heads/other", "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
    pytest.param("HEAD:refs/heads/ta", "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
    pytest.param("HEAD:refs/tags/v1", "no-tags", marks=pytest.mark.covers("no-tags", case="refuse")),
    pytest.param("HEAD:refs/notes/x", "no-oddball-refs", marks=pytest.mark.covers("no-oddball-refs", case="refuse")),
    pytest.param("HEAD:refs/pull/1/head", "no-oddball-refs", marks=pytest.mark.covers("no-oddball-refs", case="refuse")),
])
@pytest.mark.covers("gate-refused")
def test_refuses_and_nothing_lands(gate, refspec, rule):
    gate.commit(gate.ws)
    r = gate.push(refspec, "--force")
    assert r.returncode != 0
    ref = refspec.split(":")[1]
    assert gate.up_ref(ref) is None or ref == "refs/heads/main"
    assert gate.up_ref("refs/heads/main") == git("rev-parse", "main", cwd=gate.seed).stdout.strip()
    recs = gate.events("gate-refused")
    assert recs and recs[0]["reason"] == rule and rule in RULES
    assert not gate.events("gate-push")


def test_default_branch_refused_even_with_force(gate):
    before = gate.up_ref("refs/heads/main")
    gate.commit(gate.ws)
    r = gate.push("HEAD:refs/heads/main", "--force")
    assert r.returncode != 0 and "ref-allowed" in r.stderr
    assert gate.up_ref("refs/heads/main") == before


def test_multi_command_push_with_one_bad_ref_lands_nothing(gate):
    gate.commit(gate.ws)
    r = git("push", gate.url, "HEAD:refs/heads/ta/ok", "HEAD:refs/heads/main", cwd=gate.ws, check=False)
    assert r.returncode != 0
    assert gate.up_ref("refs/heads/ta/ok") is None
    refused = gate.events("gate-refused")
    assert {x["ref"] for x in refused} == {"refs/heads/ta/ok", "refs/heads/main"}      # both commands recorded


@pytest.mark.covers("gate-upstream-refused")
def test_human_moved_the_branch_after_the_cache_refreshed_compare_and_swap_refuses(gate):
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/cas").returncode == 0
    git("fetch", "-q", str(gate.upstream), "refs/heads/ta/cas", cwd=gate.seed)
    git("checkout", "-q", "FETCH_HEAD", cwd=gate.seed)
    human = gate.commit(gate.seed, "h", "human")
    gate.human_push("HEAD:refs/heads/ta/cas")
    gate.commit(gate.ws)

    async def stale(repo, d, **_kw):                      # the human's push lands after the gate's refresh, before the push
        from terracotta_general.gate.gitrun import Result
        return Result(0, b"", "")
    gate.up.refresh = stale                        # type: ignore[method-assign]
    r = gate.push("HEAD:refs/heads/ta/cas")
    assert r.returncode != 0, r.stderr
    assert gate.up_ref("refs/heads/ta/cas") == human                 # the human's commit survives
    (rec,) = gate.events("gate-upstream-refused")
    assert rec["ref"] == "refs/heads/ta/cas"


def test_human_created_the_branch_after_the_refresh_refuses_a_create(gate):
    human = gate.commit(gate.seed, "h", "human")
    gate.human_push("HEAD:refs/heads/ta/new")

    async def stale(repo, d, **_kw):
        from terracotta_general.gate.gitrun import Result
        return Result(0, b"", "")
    gate.up.refresh = stale                        # type: ignore[method-assign]
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/new").returncode != 0
    assert gate.up_ref("refs/heads/ta/new") == human


def test_chunked_5mb_push(gate):
    (gate.ws / "big.bin").write_bytes(os.urandom(5_000_000))
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "big", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/ta/big")
    assert r.returncode == 0, r.stderr
    assert gate.up_ref("refs/heads/ta/big")


def test_public_repo_is_refused(gate):
    gate.app.private = False
    gate.commit(gate.ws)
    r = gate.push("HEAD:refs/heads/ta/x")
    assert r.returncode != 0 and "private" in r.stderr
    assert gate.up_ref("refs/heads/ta/x") is None
    assert gate.events("gate-refused")[0]["reason"] == "not-private"


def test_repo_not_in_gate_list_is_refused(gate):
    git("remote", "set-url", "--push", "origin", gate.url.replace("octo/spec", "octo/other"), cwd=gate.ws)
    r = git("push", gate.url.replace("octo/spec", "octo/other"), "HEAD:refs/heads/ta/x", cwd=gate.ws, check=False)
    assert r.returncode != 0 and "not served by the gate" in r.stderr
    assert gate.events("gate-refused")[0]["reason"] == "not-eligible"


def test_unauthenticated_is_refused(gate):
    git("config", "--unset", "http.extraheader", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/ta/x")
    assert r.returncode != 0
    assert gate.up_ref("refs/heads/ta/x") is None


def test_no_credential_reaches_the_audit_log(gate):
    gate.commit(gate.ws)
    gate.push("HEAD:refs/heads/ta/x")
    gate.push("HEAD:refs/heads/main", "--force")
    text = gate.audit_buf.getvalue()
    assert "ghs_" not in text and "ws-token" not in text


@pytest.mark.parametrize("ref,rule", [
    pytest.param("refs/heads/ta/../main", "no-dotdot", marks=pytest.mark.covers("no-dotdot", case="refuse")),
    pytest.param("refs/heads/ta//x", "ref-format", marks=pytest.mark.covers("ref-format", case="refuse")),
    pytest.param("refs/heads/ta/x.lock", "ref-format", marks=pytest.mark.covers("ref-format", case="refuse")),
    pytest.param("refs/heads/ta/x y", "ref-charset", marks=pytest.mark.covers("ref-charset", case="refuse")),
    pytest.param("HEAD", "no-oddball-refs", marks=pytest.mark.covers("no-oddball-refs", case="refuse")),
    pytest.param("refs/remotes/origin/ta/x", "no-oddball-refs", marks=pytest.mark.covers("no-oddball-refs", case="refuse")),
    pytest.param("refs/heads/TA/x", "ref-allowed", marks=pytest.mark.covers("ref-allowed", case="refuse")),
])
def test_crafted_ref_commands_are_refused(gate, ref, rule):
    main = gate.up_ref("refs/heads/main")
    zero = "0" * 40
    out = gate.raw([(zero, main, ref)])
    assert "ng " in out or "unpack" in out or "ok " not in out, out
    recs = gate.events("gate-refused")
    assert recs and recs[0]["reason"] == rule, (recs, out)
    assert gate.up_ref("refs/heads/main") == main
    assert not gate.events("gate-push")


@pytest.mark.covers("duplicate-ref", case="refuse")
def test_crafted_all_or_nothing_and_bad_sha(gate):
    main, zero = gate.up_ref("refs/heads/main"), "0" * 40
    gate.raw([(zero, main, "refs/heads/ta/a"), (zero, main, "refs/heads/main2")])
    assert gate.up_ref("refs/heads/ta/a") is None
    assert {r["reason"] for r in gate.events("gate-refused")} == {"ref-allowed"}
    gate.raw([(zero, main, "refs/heads/ta/a"), (zero, main, "refs/heads/ta/a")])
    assert gate.up_ref("refs/heads/ta/a") is None
    assert "duplicate-ref" in {r["reason"] for r in gate.events("gate-refused")}


def test_shallow_cache_accepts_a_commit_reusing_an_old_blob(gate):
    """The cache holds tips only; a client pack that omits objects deep in history must still connect."""
    for i in range(3):
        gate.commit(gate.seed, "f", f"v{i}", f"c{i}")
        gate.human_push("HEAD:refs/heads/main")
    git("pull", "-q", "--ff-only", cwd=gate.ws)
    old = git("rev-parse", "HEAD~2:f", cwd=gate.ws).stdout.strip()
    sha = gate.commit(gate.ws, "f", "v0", "revert to an old blob")
    assert git("rev-parse", "HEAD:f", cwd=gate.ws).stdout.strip() == old
    r = gate.push("HEAD:refs/heads/ta/revert")
    assert r.returncode == 0, r.stderr
    assert gate.up_ref("refs/heads/ta/revert") == sha
    git("fsck", "--connectivity-only", cwd=gate.upstream)


@pytest.mark.max_push(100_000)
def test_over_size_cap_is_refused(gate):
    (gate.ws / "big.bin").write_bytes(os.urandom(2_000_000))
    git("add", "-A", cwd=gate.ws)
    git("commit", "-q", "-m", "big", cwd=gate.ws)
    r = gate.push("HEAD:refs/heads/ta/big")
    assert r.returncode != 0 and gate.up_ref("refs/heads/ta/big") is None
    assert gate.events("gate-refused")[0]["reason"] == "body-too-large"


@pytest.mark.cache_cap(1)
@pytest.mark.covers("gate-evict")
def test_cache_over_cap_is_evicted_after_the_push_and_a_cold_push_still_works(gate):
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/a").returncode == 0
    assert gate.gone == ["octo/spec"] and not list(gate.cache.root.glob("*.git"))
    assert gate.events("gate-evict")[0]["repo"] == "octo/spec"
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/b").returncode == 0           # cold again: refetch, then push
    assert gate.up_ref("refs/heads/ta/b")


@pytest.mark.covers("gate-pr")
def test_pr_for_a_branch_the_gate_pushed(gate):
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    r = gate.pr(head="ta/x", title="T", body="B")
    assert r.status_code == 200 and r.json() == {"number": 40, "url": "https://github.com/octo/spec/pull/40"}
    assert gate.app.pulls[0] == {"title": "T", "head": "ta/x", "base": "main", "body": "B", "number": 40}
    assert gate.pr(head="ta/x", title="T").json()["number"] == 40          # again: the existing one, no second PR
    assert len(gate.app.pulls) == 1
    assert gate.events("gate-pr")[0]["ref"] == "refs/heads/ta/x"


def test_pr_refusals(gate):
    gate.commit(gate.ws)
    gate.push("HEAD:refs/heads/ta/x")
    assert gate.pr(head="ta/never-pushed", title="T").status_code == 400
    assert gate.pr(head="main", title="T").status_code == 400
    assert gate.pr(head="ta/x", title="T", base="release").status_code == 400
    assert gate.pr(head="ta/x", title="").status_code == 400
    assert gate.pr(head="ta/x", title="x" * 201).status_code == 400
    assert gate.pr(head="ta/x", title="T", body="x" * 8001).status_code == 400
    assert gate.pr(head=7, title="T").status_code == 400
    assert not gate.app.pulls
    bad = gate.pr(head="ta/x", title="T", repo="octo/other")
    assert bad.status_code == 200 and b"not served" in bad.content        # not in write.push.gate
    import httpx
    assert httpx.post(gate.url.rsplit("/git/", 1)[0] + "/v1/pr", json={}).status_code == 401


def test_a_suspended_or_missing_installation_refuses_with_its_own_message(gate):
    gate.app.installed = False
    gate.commit(gate.ws)
    r = gate.push("HEAD:refs/heads/ta/x")
    assert r.returncode != 0 and "cannot verify" in r.stderr
    assert gate.events("gate-refused")[0]["reason"] == "unverifiable" and gate.up_ref("refs/heads/ta/x") is None


def test_an_unscoped_repos_cache_stays_shallow(gate):
    gate.commit(gate.ws)
    assert gate.push("HEAD:refs/heads/ta/x").returncode == 0
    assert list((gate.root / "cache").rglob("shallow"))
