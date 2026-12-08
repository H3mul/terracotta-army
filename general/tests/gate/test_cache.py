import asyncio
import functools
import os

import pytest

from terracotta_general.gate.cache import Cache, CacheError, dir_size


def sync(f):
    @functools.wraps(f)
    def w(*a, **k):
        return asyncio.run(f(*a, **k))
    return w


def fill(d, n):
    (d / "pack").write_bytes(os.urandom(n))


async def make(tmp_path, names, size=8192, **kw):
    gone = []
    c = Cache(tmp_path, on_evict=lambda r, why: gone.append(r), clock=iter(range(1000, 10**6)).__next__, **kw)
    for n in names:                                   # oldest first
        async with c.use(n) as d:
            fill(d, size)
    return c, gone


@sync
async def test_cold_creates_bare_repo_and_warm_reuses_it(tmp_path):
    c = Cache(tmp_path)
    async with c.use("Octo/Spec") as d:
        assert d.name == "octo__spec.git" and (d / "HEAD").exists()
        (d / "marker").write_text("x")
    async with c.use("octo/spec") as d2:
        assert d2 == d and (d / "marker").exists()


@pytest.mark.parametrize("bad", ["../x", "a/b/c", "x", "o/r.git", "o/..", ""])
@sync
async def test_rejects_bad_repo_names(tmp_path, bad):
    with pytest.raises(ValueError):
        Cache(tmp_path).path(bad)


@sync
async def test_eviction_order_and_target(tmp_path):
    c, gone = await make(tmp_path, ["o/a", "o/b", "o/c", "o/d"])
    one = dir_size(c.path("o/a"))
    c.cap = int(one * 3.2)
    async with c.use("o/a"):
        pass                                            # refresh a: order is now b, c, d, a
    assert c.evict() == ["o/b", "o/c"]
    assert gone == ["o/b", "o/c"]
    assert sorted(p.name for p in c.root.iterdir()) == ["o__a.git", "o__d.git"]
    assert c.evict() == []                              # under the cap: nothing to do


@sync
async def test_under_cap_evicts_nothing(tmp_path):
    c, gone = await make(tmp_path, ["o/a", "o/b"])
    assert c.evict() == [] and gone == []


@sync
async def test_repo_in_use_is_kept(tmp_path):
    c, _gone = await make(tmp_path, ["o/a", "o/b", "o/c"])
    c.cap = dir_size(c.path("o/a"))                     # room for ~1 repo
    async with c.use("o/a"):                            # oldest would go first, but it is held
        assert "o/a" not in c.evict()
    assert (c.root / "o__a.git").exists()


@sync
async def test_over_ceiling_is_refused_and_dropped(tmp_path):
    c, _ = await make(tmp_path, ["o/big"], size=200_000, ceiling=100_000)
    with pytest.raises(CacheError) as e:
        c.check_ceiling("o/big")
    assert e.value.rule == "repo-too-large" and not c.path("o/big").exists()


@sync
async def test_same_repo_is_serialised(tmp_path):
    c = Cache(tmp_path)
    order = []

    async def job(n):
        async with c.use("o/r"):
            order.append(f"in{n}")
            await asyncio.sleep(0.01)
            order.append(f"out{n}")

    await asyncio.gather(job(1), job(2))
    assert order in (["in1", "out1", "in2", "out2"], ["in2", "out2", "in1", "out1"])
