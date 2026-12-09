"""The policy tree's artifacts: JSON Schemas (T5) and the deterministic release asset with its manifest (T6)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from importlib import metadata
from pathlib import Path

from pydantic import TypeAdapter

from terracotta_general.policy_tree.loader import load_tree
from terracotta_general.policy_tree.models import SCHEMA_VERSIONS, RepoFile, Root


def schemas() -> dict[str, str]:
    """`{file name: JSON text}` per file kind. Byte-identical for the same models, so CI can diff it against the committed copy."""
    kinds = {"root": Root.model_json_schema(), "repo": TypeAdapter(RepoFile).json_schema()}
    return {f"{k}.schema.json": json.dumps(v, indent=2, sort_keys=True) + "\n" for k, v in kinds.items()}


def _files(root: Path, top: str) -> list[Path]:
    base = root / top
    out = []
    for p in sorted(base.rglob("*")) if base.is_dir() else []:
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise ValueError(f"{p.relative_to(root)} is not a regular file or directory: a release asset carries nothing else")
        if p.is_file():
            out.append(p)
    return out


def pack(root: Path, out: Path, version: str, commit: str) -> Path:
    """Validate `<root>/policy`, then write `<out>/policy-<version>.tar.gz` (policy/ and schema/) and `<out>/manifest.json`. Returns the asset.

    Deterministic: sorted members, fixed owner, mode and times, no gzip timestamp. Raises `TreeError` for an invalid tree.
    """
    load_tree(root / "policy")
    members = _files(root, "policy") + _files(root, "schema")
    buf = io.BytesIO()
    sums: dict[str, str] = {}
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for p in members:
            rel, data = p.relative_to(root).as_posix(), p.read_bytes()
            info = tarfile.TarInfo(rel)
            info.size, info.mtime, info.mode, info.uid, info.gid, info.uname, info.gname = len(data), 0, 0o644, 0, 0, "", ""
            tar.addfile(info, io.BytesIO(data))
            sums[rel] = hashlib.sha256(data).hexdigest()
    try:
        engine = metadata.version("terracotta-general")
    except metadata.PackageNotFoundError:
        engine = "0"
    out.mkdir(parents=True, exist_ok=True)
    asset = out / f"policy-{version}.tar.gz"
    asset.write_bytes(buf.getvalue())
    manifest = {"version": version, "commit": commit, "min_engine": engine, "schema_versions": list(SCHEMA_VERSIONS),
                "asset_sha256": hashlib.sha256(buf.getvalue()).hexdigest(), "files": sums}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return asset
