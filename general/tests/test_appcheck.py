import asyncio
import contextlib
import functools
import io
import json

from fake_github import FakeGitHub, new_keypair

from terracotta_general.appcheck import Watch
from terracotta_general.audit import AuditLog
from terracotta_general.github import App, GitHubError
from terracotta_general.pushes import CI_READ, PUSH_PERMS

PRIV, PUB = new_keypair()
FULL = {**PUSH_PERMS, **CI_READ}


def sync(f):
    @functools.wraps(f)
    def run(*a, **k):
        return asyncio.run(f(*a, **k))
    return run


def rig(perms, inst=None, need=FULL, key=PRIV, name="pusher"):
    fake = FakeGitHub(PUB, {1: ("octo", ["a"])})
    fake.app_perms = perms
    if inst is not None:
        fake.inst_perms = {1: inst}
    buf = io.StringIO()
    app = App(fake.client_id, key, fake.client())
    return fake, Watch({name: app}, lambda n: need, AuditLog(buf)), buf, app


@sync
async def test_a_complete_app_raises_nothing():
    _f, w, buf, _a = rig(FULL)
    await w.check("pusher")
    assert w.lines() == [] and "app-warning" not in buf.getvalue()


@sync
async def test_missing_permission_names_it_and_where_to_fix_it():
    _f, w, buf, _a = rig(PUSH_PERMS)  # no CI reads yet
    await w.check("pusher")
    [line] = w.lines()
    assert "Pusher App lacks Checks (Read-only), Actions (Read-only), Commit statuses (Read-only)" in line
    assert "https://github.com/settings/apps/ta-app" in line and "installation owner must accept" in line
    assert json.loads(buf.getvalue().splitlines()[-1])["event"] == "app-warning"
    assert w.feed()[0]["id"] == "appwarn-pusher-app-missing" and len(w.feed()[0]["text"]) <= 300


@sync
async def test_installation_that_has_not_accepted_the_new_permissions():
    _f, w, _b, _a = rig(FULL, inst=PUSH_PERMS)
    await w.check("pusher")
    [line] = w.lines()
    assert "on octo has not accepted Checks (Read-only)" in line and "https://github.com/settings/installations/1" in line


@sync
async def test_a_permission_the_pusher_must_never_hold_is_reported():
    _f, w, _b, _a = rig({**FULL, "administration": "write", "workflows": "write"})
    await w.check("pusher")
    [line] = w.lines()
    assert "holds Administration (Read and write), Workflows (Read and write), which it must not have" in line


@sync
async def test_the_reader_must_not_write():
    _f, w, _b, _a = rig({"contents": "write", "metadata": "read"}, need={"contents": "read", "metadata": "read"}, name="reader")
    await w.check("reader")
    assert "Reader App holds Contents (Read and write)" in w.lines()[0]


@sync
async def test_a_rejected_key_says_how_to_replace_it_and_a_fix_clears_the_warning():
    other, _ = new_keypair()
    _fake, w, buf, app = rig(FULL, key=other)
    await w.check("pusher")
    assert "rejected its private key or client id" in w.lines()[0]
    app._key = PRIV  # the operator replaced it
    await w.check("pusher")
    assert w.lines() == [] and '"state": "cleared"' in buf.getvalue() or '"state":"cleared"' in buf.getvalue()


@sync
async def test_unmodelled_or_unreachable_gives_no_verdict():
    _f, w, _b, _a = rig(None)  # GET /app answers 404
    await w.check("pusher")
    assert w.lines() == []


@sync
async def test_a_refused_mint_triggers_a_check_once_a_minute():
    fake, w, _b, app = rig(PUSH_PERMS)
    app.on_refused = lambda: w.poke("pusher")
    fake.inst_perms = {}
    for _ in range(3):
        with contextlib.suppress(GitHubError):
            await app.installation_token(99, ["a"], FULL)  # no such installation: GitHub refuses
    await asyncio.gather(*w._tasks)
    assert len(w.lines()) == 1 and w._last["pusher"] > 0  # one check, not three


@sync
async def test_admin_refusal_and_recovery():
    _f, w, _b, _a = rig(FULL)
    w.admin_result(False)
    assert "Admin App: GitHub refused to narrow a user token" in w.lines()[0] and "ta-policy" in w.lines()[0]
    w.admin_result(True)
    assert w.lines() == []
