"""ta-policy-tree 2.6: PolicySource against a fake release API (real `pack` output as the asset)."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import httpx
import pytest
import yaml
from factory import BROKER, repo_doc

from terracotta_general.policy_tree.pack import pack, stamp_engine
from terracotta_general.policy_tree.source import (
    Asset,
    GitHubReleaseApi,
    PolicySource,
    Release,
    ReleaseApiError,
)

ROOT = yaml.safe_dump(BROKER)


def repo_text(name: str) -> str:
    return yaml.safe_dump(repo_doc(name))

SHA = "a" * 40


class Fake:
    """GitHub's release API as the source sees it. `releases` maps tag -> (Release, {asset name: bytes})."""

    def __init__(self):
        self.releases: dict[str, tuple[Release, dict[str, bytes]]] = {}
        self.latest_tag: str | None = None
        self.on_main_shas: set[str] = {SHA}
        self.down = False
        self.etag, self.seen_etags, self.downloads = "e1", [], 0

    def add(self, tag: str, assets: dict[str, bytes], author: str = "github-actions[bot]", draft: bool = False, latest: bool = True) -> None:
        base = 100 * len(self.releases)
        rel = Release(tag, author, draft, tuple(Asset(base + i, n) for i, n in enumerate(assets, 1)))  # ids unique across releases, as GitHub's are
        self.releases[tag] = (rel, assets)
        if latest:
            self.latest_tag, self.etag = tag, f"e-{tag}"

    def _check(self):
        if self.down:
            raise ReleaseApiError("outage")

    async def latest(self, etag):
        self._check()
        self.seen_etags.append(etag)
        if etag == self.etag:
            return None, etag
        return self.releases[self.latest_tag][0], self.etag

    async def by_tag(self, tag):
        self._check()
        return self.releases[tag][0]

    async def on_main(self, sha):
        self._check()
        return sha in self.on_main_shas

    async def download(self, asset, cap):
        self._check()
        self.downloads += 1
        for rel, assets in self.releases.values():
            if asset in rel.assets:
                return assets[asset.name]
        raise AssertionError("unknown asset")


def build(tmp: Path, tag: str, repos: dict[str, str] | None = None, commit: str = SHA, root: str = ROOT) -> dict[str, bytes]:
    src = tmp / f"src-{tag}"
    (src / "policy/repos").mkdir(parents=True, exist_ok=True)
    (src / "policy/brokers").mkdir(parents=True, exist_ok=True)
    (src / "policy/brokers/git.yaml").write_text(root)
    for rel, text in (repos or {"a.yaml": repo_text("o/a")}).items():
        f = src / "policy/repos" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    (src / "schema").mkdir(exist_ok=True)
    (src / "schema/broker.schema.json").write_text("{}\n")
    out = tmp / f"out-{tag}"
    stamp_engine(src)
    pack(src, out, tag, commit)
    return {f"policy-{tag}.tar.gz": (out / f"policy-{tag}.tar.gz").read_bytes(), "manifest.json": (out / "manifest.json").read_bytes()}


def manifest_edit(assets: dict[str, bytes], tag: str, **changes) -> dict[str, bytes]:
    m = json.loads(assets["manifest.json"])
    m.update(changes)
    return {**assets, "manifest.json": json.dumps(m).encode()}


def evil_tar(tag: str, members: list[tuple[tarfile.TarInfo, bytes]], good: dict[str, bytes]) -> dict[str, bytes]:
    """An asset whose manifest vouches for the evil members' hashes, so only the extraction rules can stop it."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for info, body in members:
            info.size = len(body) if info.isreg() else 0
            tar.addfile(info, io.BytesIO(body) if info.isreg() else None)
    m = json.loads(good["manifest.json"])
    m["files"] = {i.name: hashlib.sha256(b).hexdigest() for i, b in members}
    m["asset_sha256"] = hashlib.sha256(buf.getvalue()).hexdigest()
    return {f"policy-{tag}.tar.gz": buf.getvalue(), "manifest.json": json.dumps(m).encode()}


@pytest.fixture
def env(tmp_path):
    api, log, nags = Fake(), [], []
    api.add("20261208.1", build(tmp_path, "20261208.1"))
    src = PolicySource(api, tmp_path / "state", engine="1.0", audit=lambda e, **f: log.append((e, f)), nag=lambda t, why: nags.append((t, why)))
    return api, src, log, nags, tmp_path


def poll(src):
    return asyncio.run(src.poll_once())


def test_a_good_release_is_applied_audited_and_reported(env):
    _api, src, log, _, _ = env
    a = poll(src)
    assert a and a.version == "20261208.1" and src.current.member("o/a")
    st = src.status()
    assert (st["version"], st["commit"], st["error"], st["pin"]) == ("20261208.1", SHA, None, None) and st["manifest"] == a.manifest
    assert log == [("policy-applied", {"version": "20261208.1", "commit": SHA, "manifest": a.manifest})]


def test_an_unchanged_latest_is_not_downloaded_again(env):
    api, src, *_ = env
    poll(src)
    n = api.downloads
    assert poll(src) is None and api.downloads == n and api.seen_etags[-1] == "e-20261208.1"


def test_the_same_version_with_a_new_etag_changes_nothing(env):
    api, src, *_ = env
    poll(src)
    api.etag = "fresh"
    n = api.downloads
    assert poll(src) is None and api.downloads == n


def test_a_newer_release_replaces_the_applied_one(env):
    api, src, _log, _, tmp = env
    poll(src)
    api.add("20261208.2", build(tmp, "20261208.2", {"b.yaml": repo_text("o/b")}))
    assert poll(src).version == "20261208.2" and src.current.member("o/b") and not src.current.member("o/a")


@pytest.mark.parametrize("how", ["bad-hash", "hand-made", "draft", "not-on-main", "engine-too-old", "schema-too-new", "no-manifest", "tag-mismatch", "bad-tree", "bad-manifest-json"])
def test_a_bad_release_is_ignored_the_last_good_keeps_serving_and_it_is_nagged_once(env, how):
    api, src, log, nags, tmp = env
    poll(src)
    good = build(tmp, "20261208.2")
    tag = "20261208.2"
    if how == "bad-hash":
        api.add(tag, {**good, f"policy-{tag}.tar.gz": good[f"policy-{tag}.tar.gz"] + b"x"})
    elif how == "hand-made":
        api.add(tag, good, author="someone")
    elif how == "draft":
        api.add(tag, good, draft=True)
    elif how == "not-on-main":
        api.add(tag, build(tmp, tag, commit="b" * 40))
    elif how == "engine-too-old":
        api.add(tag, manifest_edit(good, tag, min_engine="2.0"))
    elif how == "schema-too-new":
        api.add(tag, manifest_edit(good, tag, schema_versions=[2]))
    elif how == "no-manifest":
        api.add(tag, {k: v for k, v in good.items() if k != "manifest.json"})
    elif how == "tag-mismatch":
        api.add(tag, manifest_edit(good, tag, version="20261208.9"))
    elif how == "bad-tree":
        body = b"schema: 1\nkind: Nope\n"
        api.add(tag, evil_tar(tag, [(tarfile.TarInfo("policy/brokers/git.yaml"), ROOT.encode()), (tarfile.TarInfo("policy/repos/a.yaml"), body)], good))
    else:
        api.add(tag, {**good, "manifest.json": b"{not json"})
    assert poll(src) is None
    assert src.status()["version"] == "20261208.1" and src.current.member("o/a")
    assert tag in src.status()["bad"] and "refused" in src.status()["error"]
    assert poll(src) is None and len(nags) == 1 and [e for e, _ in log].count("policy-bad-release") == 1   # once per bad release
    assert nags[0][0] == tag


@pytest.mark.parametrize("member", ["symlink", "dotdot", "absolute", "outside-top", "dir", "backslash", "hardlink"])
def test_an_unsafe_member_is_refused_even_when_the_manifest_vouches_for_it(env, member):
    api, src, _, nags, tmp = env
    poll(src)
    good = build(tmp, "20261208.2")
    ti = tarfile.TarInfo
    info = {"symlink": ti("policy/brokers/git.yaml"), "dotdot": ti("policy/../x"), "absolute": ti("/etc/x"), "outside-top": ti("other/x"),
            "dir": ti("policy/d"), "backslash": ti("policy\\x"), "hardlink": ti("policy/h")}[member]
    if member == "symlink":
        info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
    if member == "dir":
        info.type = tarfile.DIRTYPE
    if member == "hardlink":
        info.type, info.linkname = tarfile.LNKTYPE, "policy/brokers/git.yaml"
    api.add("20261208.2", evil_tar("20261208.2", [(info, b"x")], good))
    assert poll(src) is None and src.status()["version"] == "20261208.1" and nags and "unsafe" in nags[0][1]


def test_members_that_differ_from_the_manifest_are_refused(env):
    api, src, _, nags, tmp = env
    poll(src)
    good = build(tmp, "20261208.2")
    m = json.loads(good["manifest.json"])
    m["files"]["policy/extra.yaml"] = "0" * 64
    api.add("20261208.2", {**good, "manifest.json": json.dumps(m).encode()})
    assert poll(src) is None and "differ from the manifest" in nags[0][1]


def test_an_outage_changes_nothing_and_records_no_bad_release(env):
    api, src, _log, nags, tmp = env
    poll(src)
    api.down = True
    assert poll(src) is None
    assert src.status()["version"] == "20261208.1" and "unavailable" in src.status()["error"] and not nags and not src.bad
    api.down = False
    api.add("20261208.2", build(tmp, "20261208.2"))
    assert poll(src).version == "20261208.2" and src.status()["error"] is None


def test_an_outage_on_start_with_nothing_saved_is_deny_all(tmp_path):
    api = Fake()
    api.add("20261208.1", build(tmp_path, "20261208.1"))
    api.down = True
    src = PolicySource(api, tmp_path / "state", engine="1.0")
    assert src.start() is None and poll(src) is None and src.current is None and "unavailable" in src.status()["error"]


def test_a_restart_during_an_outage_serves_the_saved_policy(env):
    api, src, _, _, tmp = env
    poll(src)
    api.down = True
    again = PolicySource(api, tmp / "state", engine="1.0")
    a = again.start()
    assert a and a.version == "20261208.1" and again.current.member("o/a") and poll(again) is None and again.current is not None


def test_a_saved_file_that_changed_on_the_volume_is_not_trusted(env):
    api, src, _, _, tmp = env
    poll(src)
    f = next((tmp / "state/versions").glob("*/policy/repos/a.yaml"))
    f.write_text(repo_text("o/zzz"))
    again = PolicySource(api, tmp / "state", engine="1.0")
    assert again.start() is None and "no usable saved policy" in again.status()["error"]


def test_moving_latest_backwards_is_applied_and_audited_as_a_downgrade(env):
    api, src, log, _, tmp = env
    api.add("20261208.2", build(tmp, "20261208.2", {"b.yaml": repo_text("o/b")}))
    poll(src)
    log.clear()
    api.latest_tag, api.etag = "20261208.1", "moved"
    a = poll(src)
    assert a.version == "20261208.1" and a.downgrade and src.current.member("o/a")
    assert log == [("policy-applied", {"version": "20261208.1", "commit": SHA, "manifest": a.manifest, "reason": "downgrade"})]


def test_a_pin_freezes_the_version_whatever_latest_says(env):
    api, _, _, _, tmp = env
    api.add("20261208.2", build(tmp, "20261208.2", {"b.yaml": repo_text("o/b")}))
    pinned = PolicySource(api, tmp / "pinstate", pin="20261208.1", engine="1.0")
    assert poll(pinned).version == "20261208.1" and pinned.current.member("o/a") and poll(pinned) is None and pinned.status()["pin"] == "20261208.1"


def test_old_trees_are_pruned_to_a_few(env):
    api, src, _, _, tmp = env
    for n in range(2, 7):
        api.add(f"20261208.{n}", build(tmp, f"20261208.{n}"))
        poll(src)
    assert len(list((tmp / "state/versions").iterdir())) <= 3


# --- the GitHub adapter -----------------------------------------------------------------------------------------------

def adapter(routes: dict[str, httpx.Response]):
    calls = []

    async def get(path, headers):
        calls.append((path, headers))
        r = routes[path]
        if isinstance(r, Exception):
            raise r
        return r

    return GitHubReleaseApi("o/policy", get), calls


REL = {"tag_name": "v1", "author": {"login": "github-actions[bot]"}, "draft": False, "assets": [{"id": 7, "name": "manifest.json"}]}


def test_the_adapter_maps_releases_etags_compare_and_downloads():
    api, calls = adapter({
        "/repos/o/policy/releases/latest": httpx.Response(200, json=REL, headers={"etag": 'W/"x"'}),
        "/repos/o/policy/compare/main...aaa": httpx.Response(200, json={"status": "behind"}),
        "/repos/o/policy/compare/main...bbb": httpx.Response(200, json={"status": "ahead"}),
        "/repos/o/policy/releases/assets/7": httpx.Response(200, content=b"bytes")})
    rel, etag = asyncio.run(api.latest(None))
    assert rel == Release("v1", "github-actions[bot]", False, (Asset(7, "manifest.json"),)) and etag == 'W/"x"'
    assert asyncio.run(api.on_main("aaa")) and not asyncio.run(api.on_main("bbb"))
    assert asyncio.run(api.download(Asset(7, "manifest.json"), 100)) == b"bytes"
    assert calls[3][1] == {"Accept": "application/octet-stream"}


def test_the_adapter_sends_the_etag_and_reads_304():
    api, calls = adapter({"/repos/o/policy/releases/latest": httpx.Response(304)})
    assert asyncio.run(api.latest("e")) == (None, "e") and calls[0][1] == {"If-None-Match": "e"}


@pytest.mark.parametrize("route", [httpx.Response(500), httpx.Response(200, json={"nope": 1}), httpx.ConnectError("down")])
def test_the_adapter_reports_outages_and_garbage_as_outage_not_as_a_bad_release(route):
    api, _ = adapter({"/repos/o/policy/releases/latest": route})
    with pytest.raises(ReleaseApiError):
        asyncio.run(api.latest(None))


def test_a_refused_release_is_not_refetched_while_latest_is_unchanged(env):
    api, src, _, _, tmp = env
    poll(src)
    api.add("20261208.2", {**build(tmp, "20261208.2"), "manifest.json": b"{"})
    poll(src)
    n = api.downloads
    assert poll(src) is None and api.downloads == n and api.seen_etags[-1] == "e-20261208.2"


def test_the_engine_version_is_the_tag_and_a_dev_build_compares_by_its_leading_number(tmp_path):
    from terracotta_general.policy_tree.source import _engine_tuple, engine_version

    assert _engine_tuple("v0.2.1") == (0, 2, 1) == _engine_tuple("0.2.1.dev15+ged42b86")
    assert _engine_tuple("0.10.0") > _engine_tuple("0.9.9")
    assert json.loads(build(tmp_path, "20261208.1")["manifest.json"])["min_engine"] == engine_version() != "0"  # a build that cannot name itself would never refuse anything
