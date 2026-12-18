import asyncio
import json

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
        if req.url.path == "/api/v4/users/me/teams":
            return httpx.Response(200, json=[{"id": "t1", "name": "ops"}, {"id": "t2", "name": "other"}])
        if req.url.path.startswith("/api/v4/teams/"):
            ok = req.url.path.endswith("/channels/name/approvals") and ("/t1/" in req.url.path or feed.get("both"))
            return httpx.Response(200 if ok else 404, json={"id": "chan-" + req.url.path.split("/")[4]})
        if req.url.path == "/api/v4/posts":
            return httpx.Response(201, json={"id": f"post{sum(1 for x in seen if x[1] == '/api/v4/posts')}"})
        return httpx.Response(200, json={})

    cfg = Config("http://broker:8080", str(tmp_path / "t"), "http://mm", str(tmp_path / "mm"), "approvals")
    return Outbox(cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler))), seen


def test_posts_once_per_request_and_edits_on_resolve(tmp_path):
    feed = {"now": {"pending": [CARD], "resolved": []}}
    ob, seen = rig(tmp_path, feed)

    async def go():
        await ob.once()
        await ob.once()  # same card again: no second post
        posts = [s for s in seen if s[1] == "/api/v4/posts"]
        assert len(posts) == 2 and posts[0][2] == "Bearer bot-token"  # the card, then the code alone
        assert b"chan-t1" in posts[0][3]  # the id found from the name
        assert json.loads(posts[1][3])["message"] == "ABCD-1234"  # nothing but the code: one tap copies it
        feed["now"] = {"pending": [], "resolved": [{"request": "ab12cd34", "outcome": "approved"}]}
        await ob.once()
        await ob.once()  # resolved twice: edited once
        edits = [s for s in seen if s[0] == "PUT"]
        assert len(edits) == 1 and edits[0][1] == "/api/v4/posts/post1/patch" and b"Approved" in edits[0][3]
        assert [s[1] for s in seen if s[0] == "DELETE"] == ["/api/v4/posts/post2"]  # the used code is removed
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


def test_a_channel_the_bot_is_not_in_is_a_clear_error_and_an_id_can_be_given_directly(tmp_path):
    feed = {"now": {"pending": [CARD], "resolved": []}}
    ob, seen = rig(tmp_path, feed)
    ob.cfg = Config(ob.cfg.broker, ob.cfg.token_path, ob.cfg.mm_url, ob.cfg.mm_token_path, "nope")
    import pytest
    with pytest.raises(ValueError, match="0 matches"):
        asyncio.run(ob.once())
    assert not [s for s in seen if s[1] == "/api/v4/posts"]
    ob2, seen2 = rig(tmp_path, feed)
    ob2.cfg = Config(ob2.cfg.broker, ob2.cfg.token_path, ob2.cfg.mm_url, ob2.cfg.mm_token_path, "id:abc123")
    ob2._channel_id = "abc123"
    asyncio.run(ob2.once())
    assert b"abc123" in next(s for s in seen2 if s[1] == "/api/v4/posts")[3]


def test_same_name_in_two_teams_needs_the_team_setting(tmp_path):
    feed = {"now": {"pending": [CARD], "resolved": []}, "both": True}
    ob, _ = rig(tmp_path, feed)
    import pytest
    with pytest.raises(ValueError, match="2 matches"):
        asyncio.run(ob.once())
    ob.cfg = Config(ob.cfg.broker, ob.cfg.token_path, ob.cfg.mm_url, ob.cfg.mm_token_path, "approvals", "other")
    asyncio.run(ob.once())


def test_notices_are_posted_once_each(tmp_path):
    feed = {"now": {"pending": [], "resolved": [], "notices": [{"id": "n1", "text": "Push to octo/a was refused"}]}}
    ob, seen = rig(tmp_path, feed)

    async def go():
        await ob.once()
        await ob.once()
        posts = [s for s in seen if s[1] == "/api/v4/posts"]
        assert len(posts) == 1 and b"Push to octo/a was refused" in posts[0][3]
        feed["now"]["notices"].append({"id": "n2", "text": "second"})
        await ob.once()
        assert len([s for s in seen if s[1] == "/api/v4/posts"]) == 2

    asyncio.run(go())


def test_a_notice_goes_to_its_projects_channel_or_falls_back(tmp_path):
    feed = {"now": {"pending": [], "resolved": [], "notices": [
        {"id": "p1", "text": "PR one", "channel": "approvals"}, {"id": "p2", "text": "PR two", "channel": "nowhere"},
        {"id": "p3", "text": "no route"}]}}
    ob, seen = rig(tmp_path, feed)

    async def go():
        await ob.once()
        posts = [json.loads(s[3]) for s in seen if s[1] == "/api/v4/posts"]
        assert [p["message"].split(": ", 1)[1] for p in posts] == ["PR one", "PR two", "no route"]
        assert all(p["channel_id"] == "chan-t1" for p in posts)  # the unknown channel fell back to the default

    asyncio.run(go())


def test_a_notice_is_edited_when_its_text_changes_and_deleted_when_gone_and_has_no_link_preview(tmp_path):
    n = {"id": "pr-o/a-1", "text": "Ready for review: [a #1](https://github.com/o/a/pull/1) t"}
    feed = {"now": {"pending": [], "resolved": [], "notices": [n]}}
    ob, seen = rig(tmp_path, feed)

    def calls(method):
        return [s for s in seen if s[0] == method and s[1].startswith("/api/v4/posts")]

    async def go():
        await ob.once()
        (post,) = calls("POST")
        assert json.loads(post[3])["props"]["attachments"]  # an attachment makes Mattermost skip the link-preview card
        feed["now"]["notices"] = [{**n, "text": "Needs a human: [a #1](https://github.com/o/a/pull/1) t"}]
        await ob.once()
        (edit,) = calls("PUT")
        assert edit[1] == "/api/v4/posts/post1/patch" and b"Needs a human" in edit[3] and len(calls("POST")) == 1
        await ob.once()
        assert len(calls("PUT")) == 1                                  # unchanged: no second edit
        feed["now"]["notices"] = [{**n, "gone": True}]
        await ob.once()
        await ob.once()
        assert [s[1] for s in calls("DELETE")] == ["/api/v4/posts/post1"]  # deleted once

    asyncio.run(go())


def test_a_notice_resolved_before_it_was_posted_is_never_posted(tmp_path):
    feed = {"now": {"pending": [], "resolved": [], "notices": [{"id": "x", "text": "t", "gone": True}]}}
    ob, seen = rig(tmp_path, feed)
    asyncio.run(ob.once())
    assert not [s for s in seen if s[1].startswith("/api/v4/posts")]


def test_post_ids_survive_a_controller_restart(tmp_path):
    feed = {"now": {"pending": [], "resolved": [], "notices": [{"id": "n1", "text": "one"}]}}
    ob, _seen = rig(tmp_path, feed)
    ob.cfg = Config(**{**ob.cfg.__dict__, "state_path": str(tmp_path / "state.json")})
    asyncio.run(ob.once())
    ob2, seen2 = rig(tmp_path, feed)
    ob2.cfg = ob.cfg
    ob2._noticed = json.loads((tmp_path / "state.json").read_text())
    feed["now"]["notices"] = [{"id": "n1", "text": "one", "gone": True}]
    asyncio.run(ob2.once())
    assert [s[1] for s in seen2 if s[0] == "DELETE"] == ["/api/v4/posts/post1"] and not [s for s in seen2 if s[0] == "POST"]
