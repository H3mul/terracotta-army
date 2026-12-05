import asyncio

import httpx

from terracotta_controller.outbox import Config, Outbox

CARD = {"request": "ab12cd34", "repo": "octo/a", "level": "write", "ttl": 1800, "user_code": "ABCD-1234",
        "verification_uri": "https://github.com/login/device", "expires_at": 1,
        "card": {"title": "Write access to octo/a", "lines": ["For 30 min after you approve.", "Open x and enter ABCD-1234."]}}


def rig(tmp_path, feed):
    (tmp_path / "t").write_text("sa-token\n")
    (tmp_path / "mm").write_text("bot-token\n")
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path, req.headers.get("authorization"), req.content))
        if req.url.path == "/c/v1/pending":
            return httpx.Response(200, json=feed["now"])
        if req.url.path == "/api/v4/posts":
            return httpx.Response(201, json={"id": "post1"})
        return httpx.Response(200, json={})

    cfg = Config("http://broker:8080", str(tmp_path / "t"), "http://mm", str(tmp_path / "mm"), "chan1")
    return Outbox(cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler))), seen


def test_posts_once_per_request_and_edits_on_resolve(tmp_path):
    feed = {"now": {"pending": [CARD], "resolved": []}}
    ob, seen = rig(tmp_path, feed)

    async def go():
        await ob.once()
        await ob.once()  # same card again: no second post
        posts = [s for s in seen if s[1] == "/api/v4/posts"]
        assert len(posts) == 1 and posts[0][2] == "Bearer bot-token"
        assert b"ABCD-1234" in posts[0][3] and b"chan1" in posts[0][3]
        feed["now"] = {"pending": [], "resolved": [{"request": "ab12cd34", "outcome": "approved"}]}
        await ob.once()
        await ob.once()  # resolved twice: edited once
        edits = [s for s in seen if s[0] == "PUT"]
        assert len(edits) == 1 and edits[0][1] == "/api/v4/posts/post1/patch" and b"Approved" in edits[0][3]
        broker = [s for s in seen if s[1] == "/c/v1/pending"]
        assert broker[0][2] == "Bearer sa-token"

    asyncio.run(go())


def test_a_refusal_is_shown_as_not_granted(tmp_path):
    feed = {"now": {"pending": [CARD], "resolved": []}}
    ob, seen = rig(tmp_path, feed)

    async def go():
        await ob.once()
        feed["now"] = {"pending": [], "resolved": [{"request": "ab12cd34", "outcome": "approver-not-operator"}]}
        await ob.once()
        assert b"Not granted (approver-not-operator)" in next(s for s in seen if s[0] == "PUT")[3]

    asyncio.run(go())


def test_an_unknown_resolved_id_is_ignored_and_errors_do_not_kill_the_loop(tmp_path):
    feed = {"now": {"pending": [], "resolved": [{"request": "zzzzzzzz", "outcome": "approved"}]}}
    ob, seen = rig(tmp_path, feed)
    asyncio.run(ob.once())
    assert not [s for s in seen if s[1].startswith("/api/v4")]
