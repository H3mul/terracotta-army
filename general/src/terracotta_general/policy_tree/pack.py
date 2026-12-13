"""The policy tree's artifacts: JSON Schemas (T5) and the deterministic release asset with its manifest (T6)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

from terracotta_general.policy_tree.loader import load_tree
from terracotta_general.policy_tree.models import KINDS, SCHEMA_VERSIONS
from terracotta_general.policy_tree.source import engine_version


def schemas() -> dict[str, str]:
    """`{file name: JSON text}` per kind. Byte-identical for the same models, so CI can diff it against the committed copy."""
    return {f"{re.sub('(?<!^)(?=[A-Z])', '-', k).lower()}.schema.json": json.dumps(v.model.model_json_schema(), indent=2, sort_keys=True) + "\n" for k, v in KINDS.items()}


def _files(root: Path, top: str) -> list[Path]:
    base = root / top
    out = []
    for p in sorted(base.rglob("*")) if base.is_dir() else []:
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise ValueError(f"{p.relative_to(root)} is not a regular file or directory: a release asset carries nothing else")
        if p.is_file():
            out.append(p)
    return out


STAMP = ".engine-validated"  # beside policy/ and schema/, never inside the asset


def stamp_engine(root: Path) -> str:
    """`policy validate` records the engine version it ran on; `pack` writes that as `min_engine` (ta-policy-tree 15.1)."""
    v = engine_version()
    (root / STAMP).write_text(v + "\n")
    return v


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
        engine = (root / STAMP).read_text().strip()
    except OSError:
        raise ValueError(f"no {STAMP} in {root}: run `policy validate {root / 'policy'}` first; its engine version becomes min_engine") from None
    if not engine:
        raise ValueError(f"{root / STAMP} is empty: run `policy validate` again")
    out.mkdir(parents=True, exist_ok=True)
    asset = out / f"policy-{version}.tar.gz"
    asset.write_bytes(buf.getvalue())
    manifest = {"version": version, "commit": commit, "min_engine": engine, "schema_versions": list(SCHEMA_VERSIONS),
                "asset_sha256": hashlib.sha256(buf.getvalue()).hexdigest(), "files": sums}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return asset
