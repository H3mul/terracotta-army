"""Where the broker and the gate get their policy: a verified release of the policy repo (ta-policy-tree T6, 2.6).

`poll_once` asks GitHub for the latest release (or the pinned one), accepts it only if every check below passes, and swaps it in.
Anything else leaves the last good policy serving: an invalid, hand-made or off-`main` release is ignored and reported once.
Checks, in order: published by `github-actions[bot]` (not a draft); the manifest names this version and a commit that is on
`main`; the engine can read its schema versions; the asset's hash matches the manifest; every member is a regular file under
`policy/` or `schema/` with the manifest's hash; the tree loads and its invariants hold.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import random
import re
import shutil
import tarfile
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from importlib import metadata
from pathlib import Path
from typing import Any, Protocol, cast

from terracotta_general.policy_tree.loader import TreeError
from terracotta_general.policy_tree.models import SCHEMA_VERSIONS
from terracotta_general.policy_tree.policyset import PolicySet

PUBLISHER = "github-actions[bot]"
MAX_MANIFEST, MAX_ASSET = 1 << 20, 64 << 20
MAX_MEMBERS, MAX_MEMBER, MAX_TOTAL = 5000, 1 << 20, 16 << 20
KEEP = 3
_SHA = re.compile(r"[0-9a-f]{40}")
_TAGS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")  # a tag becomes a directory name: nothing else gets through


ASSET_FILE = "asset.tar.gz"


class BadRelease(Exception):
    """A release that must not be applied. The message is the reason that goes to the audit log and the nag."""


class ReleaseApiError(Exception):
    """GitHub could not answer (outage, rate limit, a malformed reply). Not the release's fault: nothing is recorded against it."""


@dataclass(frozen=True)
class Asset:
    id: int
    name: str


@dataclass(frozen=True)
class Release:
    tag: str
    author: str
    draft: bool
    assets: tuple[Asset, ...]


class ReleaseApi(Protocol):
    async def latest(self, etag: str | None) -> tuple[Release | None, str | None]:
        """The latest release and its ETag; `(None, etag)` when GitHub says it has not changed."""
        ...

    async def by_tag(self, tag: str) -> Release: ...

    async def on_main(self, sha: str) -> bool:
        """Is `sha` an ancestor of, or equal to, the head of `main`?"""
        ...

    async def download(self, asset: Asset, cap: int) -> bytes: ...


@dataclass(frozen=True)
class Applied:
    version: str
    commit: str
    manifest: str  # sha256 of manifest.json
    set: PolicySet = field(compare=False, repr=False)
    downgrade: bool = False


def _engine_tuple(v: str) -> tuple[int, ...]:
    """`v0.2.1`, `0.2.1` or `0.2.1.dev3+gabc`: the leading dotted number, which is all a minimum needs."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else (0,)


def _order(version: str) -> tuple[int, ...] | None:
    """`<UTC date>.<run number>` as a sortable tuple; None for a version that does not follow that."""
    return tuple(int(x) for x in version.split(".")) if re.fullmatch(r"\d+(\.\d+)+", version) else None


def engine_version() -> str:
    try:
        return metadata.version("terracotta-general")
    except metadata.PackageNotFoundError:
        return "0"


def parse_manifest(raw: bytes, tag: str) -> dict[str, Any]:
    try:
        m = json.loads(raw)
        ok = (isinstance(m, dict) and m["version"] == tag and _SHA.fullmatch(m["commit"]) and re.fullmatch(r"[0-9a-f]{64}", m["asset_sha256"])
              and isinstance(m["files"], dict) and all(isinstance(k, str) and re.fullmatch(r"[0-9a-f]{64}", str(v)) for k, v in m["files"].items())
              and isinstance(m["schema_versions"], list) and isinstance(m["min_engine"], str))
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise BadRelease("manifest.json is malformed or names a different version")
    return dict(m)


def extract(data: bytes, files: dict[str, str], dest: Path) -> None:
    """Write the asset's members under `dest`, only regular files named in `files`, each with its hash. Our own reader, not `extractall`."""
    seen, total = set(), 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for i, m in enumerate(tar):
                if i >= MAX_MEMBERS:
                    raise BadRelease("the asset has too many members")
                parts = m.name.split("/")
                if (not m.isreg() or m.name.startswith("/") or "\\" in m.name or "\0" in m.name or "" in parts or ".." in parts or "." in parts
                        or parts[0] not in ("policy", "schema") or len(parts) < 2):
                    raise BadRelease(f"unsafe or unexpected member {m.name[:80]!r}")
                if m.size > MAX_MEMBER or (total := total + m.size) > MAX_TOTAL:
                    raise BadRelease("the asset is larger than the allowed size")
                f = tar.extractfile(m)
                body = f.read() if f else b""
                if files.get(m.name) != hashlib.sha256(body).hexdigest() or m.name in seen:
                    raise BadRelease(f"{m.name} does not match the manifest")
                seen.add(m.name)
                out = dest / m.name
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(body)
    except (tarfile.TarError, EOFError, OSError, ValueError) as e:
        raise BadRelease(f"the asset is not a readable tar.gz ({e.__class__.__name__})") from None
    if seen != set(files):
        raise BadRelease("the asset's members differ from the manifest's list")


class PolicySource:
    def __init__(self, api: ReleaseApi | None, state_dir: str | Path, *, pin: str | None = None, engine: str | None = None,
                 clock: Callable[[], float] = time.time, audit: Callable[..., Any] | None = None, nag: Callable[[str, str], Any] | None = None):
        self._api, self._dir, self._pin, self._engine, self._clock = cast(ReleaseApi, api), Path(state_dir), pin, engine or engine_version(), clock
        self._audit, self._nag = audit or (lambda *a, **k: None), nag or (lambda *a: None)
        self._etag: str | None = None
        self._seen_etag: str | None = None
        self.applied: Applied | None = None
        self.applied_at: float | None = None
        self.error: str | None = None
        self.bad: dict[str, str] = {}  # tag -> reason, each nagged once

    def bind_api(self, api: ReleaseApi) -> None:
        """The release API needs the Reader App, which needs the policy's client id: so it is attached after construction."""
        self._api = api

    # --- what callers read ------------------------------------------------------------------------------------------
    @property
    def current(self) -> PolicySet | None:
        return self.applied.set if self.applied else None

    def status(self) -> dict[str, Any]:
        a = self.applied
        return {"version": a.version if a else None, "commit": a.commit if a else None, "manifest": a.manifest if a else None,
                "applied_at": self.applied_at, "pin": self._pin, "error": self.error, "bad": dict(self.bad)}

    # --- start: the last good policy from the state volume ------------------------------------------------------------
    def start(self) -> Applied | None:
        """Load the last good tree, re-checking its files against the manifest saved beside it. None: nothing good (deny-all until a poll succeeds)."""
        try:
            saved = json.loads((self._dir / "last-good.json").read_text())
            root = self._dir / "versions" / saved["dir"]
            raw = (root / "manifest.json").read_bytes()
            if hashlib.sha256(raw).hexdigest() != saved["manifest"]:
                raise BadRelease("saved manifest changed")
            m = parse_manifest(raw, saved["version"])
            for rel, digest in m["files"].items():
                if hashlib.sha256((root / rel).read_bytes()).hexdigest() != digest:
                    raise BadRelease(f"saved {rel} changed")
            self.applied, self.applied_at = Applied(saved["version"], m["commit"], saved["manifest"], PolicySet.load(root / "policy")), saved["applied_at"]
        except (OSError, ValueError, KeyError, TypeError, BadRelease, TreeError) as e:
            self.error = f"no usable saved policy ({e.__class__.__name__})"
            self.applied = None
        return self.applied

    def bundle(self) -> dict[str, str] | None:
        """The applied release as the gate takes it (`GET /s/v1/policy`): version, manifest text and the asset, base64. None when nothing
        is applied or the saved tree predates the kept asset."""
        try:
            saved = json.loads((self._dir / "last-good.json").read_text())
            root = self._dir / "versions" / saved["dir"]
            if not self.applied or saved["version"] != self.applied.version:
                return None
            return {"version": saved["version"], "manifest": (root / "manifest.json").read_text(),
                    "asset": base64.b64encode((root / ASSET_FILE).read_bytes()).decode()}
        except (OSError, ValueError, KeyError):
            return None

    # --- one poll ----------------------------------------------------------------------------------------------------
    async def poll_once(self) -> Applied | None:
        """Apply a newer or different good release. Returns it, or None when nothing changed or the release was refused."""
        tag = ""
        try:
            got, etag = (await self._api.by_tag(self._pin), None) if self._pin else await self._api.latest(self._etag)
            if got is None:  # not modified
                self.error = None
                return None
            rel, tag, self._seen_etag = got, got.tag, etag
            if self.applied and self.applied.version == tag:
                self._etag, self.error = etag, None
                return None
            if tag in self.bad:
                return None  # already refused and nagged; the same bytes would be refused again
            applied = await self._verify(rel)
        except ReleaseApiError as e:
            self.error = f"GitHub unavailable: {e}"
            return None
        except BadRelease as e:
            self.error = f"release {tag or '?'} refused: {e}"
            self._etag = self._seen_etag  # the same refused release answers 304 from now on
            if tag and tag not in self.bad:
                self.bad[tag] = str(e)
                self._audit("policy-bad-release", version=tag[:64], reason=str(e)[:200])
                self._nag(tag, str(e))
            return None
        self._etag, self.error = etag, None
        before, after = (_order(self.applied.version) if self.applied else None), _order(applied.version)
        if before and after and after < before:  # `latest` moved backwards: a deliberate rollback, applied and audited as one
            applied = replace(applied, downgrade=True)
        self.applied, self.applied_at = applied, self._clock()
        self._audit("policy-applied", version=applied.version[:64], commit=applied.commit, manifest=applied.manifest[:64],
                    **({"reason": "downgrade"} if applied.downgrade else {}))
        return applied

    async def _verify(self, rel: Release) -> Applied:
        if rel.author != PUBLISHER or rel.draft:
            raise BadRelease(f"not published by {PUBLISHER}")
        if not _TAGS.fullmatch(rel.tag):
            raise BadRelease("the release tag is not a plain version")
        names = {a.name: a for a in rel.assets}
        asset, man = names.get(f"policy-{rel.tag}.tar.gz"), names.get("manifest.json")
        if not asset or not man:
            raise BadRelease("the release has no policy asset and manifest.json")
        raw = await self._api.download(man, MAX_MANIFEST)
        m = parse_manifest(raw, rel.tag)
        if not set(m["schema_versions"]) <= set(SCHEMA_VERSIONS) or _engine_tuple(m["min_engine"]) > _engine_tuple(self._engine):
            raise BadRelease(f"needs engine {m['min_engine']} with schema {m['schema_versions']}; this is {self._engine} reading {list(SCHEMA_VERSIONS)}")
        if not await self._api.on_main(m["commit"]):
            raise BadRelease(f"commit {m['commit'][:12]} is not on main")
        data = await self._api.download(asset, MAX_ASSET)
        if hashlib.sha256(data).hexdigest() != m["asset_sha256"]:
            raise BadRelease("the asset's hash does not match the manifest")
        (self._dir / "versions").mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="tmp-", dir=self._dir))
        try:
            extract(data, m["files"], tmp)
            (tmp / "manifest.json").write_bytes(raw)
            (tmp / ASSET_FILE).write_bytes(data)  # kept so the broker can hand the same verified release to the gate (`bundle`)
            try:
                loaded = PolicySet.load(tmp / "policy")
            except TreeError as e:
                raise BadRelease(f"the policy does not load: {str(e).splitlines()[0]}") from None
            msum = hashlib.sha256(raw).hexdigest()
            dest = self._dir / "versions" / f"{rel.tag}-{msum[:8]}"
            shutil.rmtree(dest, ignore_errors=True)
            os.replace(tmp, dest)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self._save(rel.tag, dest.name, msum)
        return Applied(rel.tag, m["commit"], msum, loaded)

    def _save(self, version: str, dirname: str, manifest: str) -> None:
        """The last-good pointer, swapped atomically; older trees beyond KEEP are removed. A failed save only costs the restart fallback."""
        try:
            f = self._dir / "last-good.json"
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps({"version": version, "dir": dirname, "manifest": manifest, "applied_at": self._clock()}))
            os.replace(tmp, f)
            old = sorted((p for p in (self._dir / "versions").iterdir() if p.name != dirname), key=lambda p: p.stat().st_mtime, reverse=True)
            for p in old[KEEP - 1:]:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass

    async def run(self, interval: float = 60.0, jitter: float = 10.0, sleep: Callable[[float], Any] = asyncio.sleep) -> None:
        while True:
            await self.poll_once()
            await sleep(interval + random.uniform(0, jitter))


class GitHubReleaseApi:
    """`ReleaseApi` over GitHub's REST API. `get(path, headers)` returns an `httpx.Response` made with a fresh Reader token and follows
    redirects (an asset download redirects to storage; httpx drops the Authorization header on the cross-origin hop)."""

    def __init__(self, repo: str, get: Callable[..., Any]):
        self._repo, self._get = repo, get

    async def _call(self, path: str, headers: dict[str, str] | None = None) -> Any:
        try:
            return await self._get(path, headers or {})
        except Exception as e:  # noqa: BLE001 - any transport or auth failure is an outage, not a verdict on a release
            raise ReleaseApiError(e.__class__.__name__) from None

    @staticmethod
    def _release(j: Any) -> Release:
        try:
            return Release(str(j["tag_name"]), str((j.get("author") or {}).get("login", "")), bool(j.get("draft")),
                           tuple(Asset(int(a["id"]), str(a["name"])) for a in j.get("assets", [])))
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ReleaseApiError("malformed release") from None

    async def latest(self, etag: str | None) -> tuple[Release | None, str | None]:
        r = await self._call(f"/repos/{self._repo}/releases/latest", {"If-None-Match": etag} if etag else None)
        if r.status_code == 304:
            return None, etag
        if r.status_code != 200:
            raise ReleaseApiError(f"status {r.status_code}")
        return self._release(r.json()), r.headers.get("etag")

    async def by_tag(self, tag: str) -> Release:
        r = await self._call(f"/repos/{self._repo}/releases/tags/{tag}")
        if r.status_code != 200:
            raise ReleaseApiError(f"status {r.status_code}")
        return self._release(r.json())

    async def on_main(self, sha: str) -> bool:
        r = await self._call(f"/repos/{self._repo}/compare/main...{sha}")
        if r.status_code != 200:
            raise ReleaseApiError(f"status {r.status_code}")
        return bool(r.json().get("status") in ("identical", "behind"))  # behind: `sha` is an ancestor of main's head

    async def download(self, asset: Asset, cap: int) -> bytes:
        r = await self._call(f"/repos/{self._repo}/releases/assets/{asset.id}", {"Accept": "application/octet-stream"})
        if r.status_code != 200:
            raise ReleaseApiError(f"status {r.status_code}")
        if len(r.content) > cap:
            raise BadRelease(f"{asset.name} is larger than {cap} bytes")
        return bytes(r.content)
