import asyncio
import subprocess
import tarfile

import httpx
import pytest

from terracotta_controller.preflight import harvest, preflight


def run(tmp_path, answers, repos):
    (tmp_path / "t").write_text("sa-token\n")
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.url.path, req.url.params["repo"], req.headers["authorization"]))
        a = answers[req.url.params["repo"]]
        if isinstance(a, Exception):
            raise a
        return httpx.Response(a[0], json=a[1]) if a[1] is not None else httpx.Response(a[0], text="not json")

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return asyncio.run(preflight("http://b", str(tmp_path / "t"), repos, http)), seen


def test_all_eligible_dispatches_and_asks_with_the_controller_token(tmp_path):
    v, seen = run(tmp_path, {"o/a": (200, {"eligible": True, "reason": "ok"}), "o/s": (200, {"eligible": True, "reason": "ok", "kind": "gate"})},
                  ["o/a", "o/s"])
    assert v.ok and seen[0] == ("/c/v1/push-eligible", "o/a", "Bearer sa-token") and len(seen) == 2


@pytest.mark.parametrize("answer,reason", [
    ((200, {"eligible": False, "reason": "not_listed"}), "not_listed"),
    ((200, {"eligible": False, "reason": "not_confined"}), "not_confined"),
    ((200, {"eligible": False, "reason": "<script>"}), "bad_answer"),          # only the broker's fixed words pass
    ((200, {"reason": "ok"}), "bad_answer"),
    ((200, {"eligible": "yes"}), "bad_answer"),
    ((403, {"eligible": True}), "bad_answer"),
    ((200, None), "unreachable"),
    (httpx.ConnectError("x"), "unreachable"),
])
def test_anything_but_a_clear_yes_refuses_with_repo_not_onboarded(tmp_path, answer, reason):
    ok = (200, {"eligible": True, "reason": "ok"})
    v, seen = run(tmp_path, {"o/a": ok, "o/b": answer, "o/c": ok}, ["o/a", "o/b", "o/c"])
    assert (v.ok, v.refusal, v.repo, v.reason) == (False, "repo_not_onboarded", "o/b", reason)
    assert len(seen) == 2                                                       # stops at the first refusal


def test_a_malformed_repo_name_is_refused_without_asking(tmp_path):
    v, seen = run(tmp_path, {}, ["o/a?x=1"])
    assert not v.ok and not seen


def test_harvest_keeps_the_branch_and_drops_links(tmp_path):
    g = tmp_path / "work"
    g.mkdir()
    sh = lambda *a: subprocess.run(["git", "-C", str(g), "-c", "user.email=a@a", "-c", "user.name=a", *a], check=True, capture_output=True)
    sh("init", "-q", "-b", "ta/x")
    sh("commit", "-q", "--allow-empty", "-m", "one")
    (g / "link").symlink_to("/etc/passwd")
    out = harvest(str(g), str(tmp_path / "h.tgz"))
    with tarfile.open(out) as t:
        names = t.getnames()
    assert "work/.git/HEAD" in names and not any(n.endswith("link") for n in names)
    with pytest.raises(ValueError):
        harvest(str(tmp_path), str(tmp_path / "x.tgz"))
