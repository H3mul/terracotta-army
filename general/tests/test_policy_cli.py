"""ta-policy-tree 2.4, 10.9: `policy validate | schema | pack`."""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
from pathlib import Path

import yaml
from factory import BROKER, repo_doc, write_tree
from typer.testing import CliRunner

from terracotta_general.cli import app
from terracotta_general.policy_tree.models import KINDS
from terracotta_general.policy_tree.pack import schemas, stamp_engine

runner = CliRunner()


def test_validate_ok_and_every_problem_listed(tmp_path):
    write_tree(tmp_path, None, **{"o/x": {}})
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 0 and "ok: 1 member repos" in r.output
    (tmp_path / "repos/y.yaml").write_text("schema: 1\nkind: Nope\n")
    (tmp_path / "repos/z.yml").write_text("x")
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 1 and "repos/y.yaml" in r.output and "repos/z.yml" in r.output


def test_validate_warns_when_there_is_no_broker_document(tmp_path):
    write_tree(tmp_path)
    (tmp_path / "brokers" / "git.yaml").unlink()
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 0 and "no GitBroker document" in r.output


def test_validate_refuses_a_missing_root_key(tmp_path):
    write_tree(tmp_path)
    (tmp_path / "brokers").mkdir(exist_ok=True)
    (tmp_path / "brokers" / "git.yaml").write_text(yaml.safe_dump({k: v for k, v in BROKER.items() if k != "grants"}))
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 1 and "brokers/git.yaml: grants: required key is missing" in r.output


def test_validate_refuses_a_cross_document_invariant(tmp_path):
    write_tree(tmp_path, None, **{"o/x": {"grants": {"push": {"allowed_refs": ["main"], "denied_refs": []}}}})
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 1 and "default-needs-paths" in r.output
    write_tree(tmp_path)
    (tmp_path / "repos/b.yaml").write_text(yaml.safe_dump(repo_doc("o/b")) + "---\n" + yaml.safe_dump(repo_doc("o/b")))
    r = runner.invoke(app, ["policy", "validate", str(tmp_path)])
    assert r.exit_code == 1 and "name-once" in r.output


def test_schema_is_deterministic_and_describes_the_models(tmp_path):
    r = runner.invoke(app, ["policy", "schema", str(tmp_path)])
    assert r.exit_code == 0
    assert {p.name for p in tmp_path.iterdir()} == {"git-broker.schema.json", "git-repo.schema.json", "workspace-tool.schema.json"}
    for name, text in schemas().items():
        assert (tmp_path / name).read_text() == text
    broker = json.loads((tmp_path / "git-broker.schema.json").read_text())
    assert broker["properties"]["schema"]["description"] and set(broker["required"]) == {"schema", "kind", "metadata", "grants", "notify"}
    repo = json.loads((tmp_path / "git-repo.schema.json").read_text())
    assert set(repo["required"]) == {"schema", "kind", "metadata", "repo"} and repo["properties"]["kind"]["const"] == "GitRepo"
    assert set(KINDS) == {"GitBroker", "GitRepo", "WorkspaceTool"}  # one schema per kind in the table


PACK_ROOT = {"policy/brokers/git.yaml": yaml.safe_dump(BROKER), "policy/repos/a.yaml": yaml.safe_dump(repo_doc("o/a")), "schema/broker.schema.json": "{}\n"}


def _pack_root(tmp_path: Path) -> Path:
    for rel, text in PACK_ROOT.items():
        f = tmp_path / "src" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    stamp_engine(tmp_path / "src")  # what `policy validate` leaves behind
    return tmp_path / "src"


def test_pack_is_deterministic_and_the_manifest_matches_the_asset(tmp_path):
    src = _pack_root(tmp_path)
    runs = []
    for n in ("one", "two"):
        os.utime(src / "policy/brokers/git.yaml", (n == "one" and 1 or 99999,) * 2)  # mtimes must not leak into the asset
        r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / n), "20261208.1", "a" * 40])
        assert r.exit_code == 0, r.output
        runs.append(((tmp_path / n / "policy-20261208.1.tar.gz").read_bytes(), json.loads((tmp_path / n / "manifest.json").read_text())))
    assert runs[0] == runs[1]
    asset, manifest = runs[0]
    with tarfile.open(tmp_path / "one/policy-20261208.1.tar.gz") as tar:
        assert tar.getnames() == ["policy/brokers/git.yaml", "policy/repos/a.yaml", "schema/broker.schema.json"]
        assert all(m.isreg() and m.uid == 0 and m.mtime == 0 for m in tar.getmembers())
    assert set(manifest["files"]) == set(PACK_ROOT) and manifest["commit"] == "a" * 40 and manifest["schema_versions"] == [1]
    assert manifest["asset_sha256"] == hashlib.sha256(asset).hexdigest()


def test_pack_refuses_an_invalid_tree_and_an_unsafe_member(tmp_path):
    src = _pack_root(tmp_path)
    (src / "schema/link.json").symlink_to(src / "schema/broker.schema.json")
    r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"])
    assert r.exit_code == 1 and "not a regular file" in r.output and not (tmp_path / "o/policy-v.tar.gz").exists()
    (src / "schema/link.json").unlink()
    (src / "policy/repos/a.yaml").write_text("schema: 1\nkind: Nope\n")
    r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"])
    assert r.exit_code == 1 and "repos/a.yaml" in r.output and not (tmp_path / "o/policy-v.tar.gz").exists()


def test_validate_stamps_the_engine_and_pack_writes_it_as_min_engine(tmp_path):
    from terracotta_general.policy_tree.source import engine_version
    src = _pack_root(tmp_path)
    (src / ".engine-validated").unlink()
    r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"])
    assert r.exit_code == 1 and "run `policy validate" in r.output and not (tmp_path / "o").exists()   # no stamp, no release
    assert runner.invoke(app, ["policy", "validate", str(src / "policy")]).exit_code == 0
    assert (src / ".engine-validated").read_text().strip() == engine_version()
    (src / ".engine-validated").write_text("9.9.9\n")                                              # what a different validating engine would leave
    assert runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"]).exit_code == 0
    assert json.loads((tmp_path / "o/manifest.json").read_text())["min_engine"] == "9.9.9"           # the stamp, not the packing engine
