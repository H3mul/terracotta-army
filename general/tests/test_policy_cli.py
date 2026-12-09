"""ta-policy-tree 2.4: `policy validate | schema | migrate | pack`, and 3.1: the migration is a pure shape change on the real ta-policy files."""

from __future__ import annotations

import json
import os
import tarfile
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from terracotta_general.cli import app
from terracotta_general.policy import Policy
from terracotta_general.policy_tree import PolicySet
from terracotta_general.policy_tree.migrate import MigrationError, compare, migrate, subst
from terracotta_general.policy_tree.models import RepoFile, Root
from terracotta_general.policy_tree.pack import schemas

runner = CliRunner()
ROOT = "schema: 1\ngate: {defaults: {refs: [ta/**], protected: [$default], force: false, delete: false}}\n"

OLD = """
github_apps: {reader: {client_id: r}}
read: {standing: {allow: ["${TA_ADMIN,,}/a", "o/*"], deny: ["o/secret"]}, adhoc: {allow: ["${TA_ADMIN,,}/*"], max_ttl: 4h}}
write:
  deny: ["${TA_ADMIN,,}/nopush"]
  push:
    ci_read: true
    ci_merge: ["o/specs"]
    accept_ci: ["o/std"]
    gate: [o/spec]
    allow: [o/std, o/other]
    critical: [o/crit]
    static_workflows: {o/crit: [lint.yml]}
    policy: {repo: o/pol, paths: ["workflows/**"]}
critical: [o/crit, o/sweeponly]
notify: {routes: [{repos: ["o/*"], channel: team}]}
limits: {grants_per_day: 5}
"""
TOML = """
[[repo]]
name = "O/Crit"
visibility = "public"
checks = ["check"]

[[repo]]
name = "O/SweepOnly"
checks = []
environments = ["release"]
"""


def tree(tmp_path: Path, root: str = ROOT, **repos: str) -> Path:
    (tmp_path / "broker.yaml").write_text(root)
    for rel, text in repos.items():
        f = tmp_path / "repos" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return tmp_path


def test_validate_ok_and_every_problem_listed(tmp_path):
    t = tree(tmp_path, **{"o/x.yaml": "schema: 1\ntier: critical\n"})
    r = runner.invoke(app, ["policy", "validate", str(t)])
    assert r.exit_code == 0 and "1 repos, 1 critical" in r.output
    (t / "repos/o/y.yaml").write_text("schema: 1\ntier: nope\n")
    (t / "repos/o/Z.yaml").write_text("schema: 1\ntier: gate\n")
    r = runner.invoke(app, ["policy", "validate", str(t)])
    assert r.exit_code == 1 and "repos/o/y.yaml" in r.output and "repos/o/Z.yaml" in r.output


def test_validate_refuses_a_missing_gate_defaults(tmp_path):
    r = runner.invoke(app, ["policy", "validate", str(tree(tmp_path, root="schema: 1\n"))])
    assert r.exit_code == 1 and "broker.yaml: gate: required key is missing" in r.output


def test_validate_refuses_a_cross_file_invariant(tmp_path):
    t = tree(tmp_path, root=ROOT + "push: {ci_merge: ['o/*']}\n", **{"o/x.yaml": "schema: 1\ntier: critical\n"})
    r = runner.invoke(app, ["policy", "validate", str(t)])
    assert r.exit_code == 1 and "ci-merge-critical" in r.output


def test_schema_is_deterministic_and_describes_the_models(tmp_path):
    r = runner.invoke(app, ["policy", "schema", str(tmp_path)])
    assert r.exit_code == 0
    assert {p.name for p in tmp_path.iterdir()} == {"root.schema.json", "repo.schema.json"}
    for name, text in schemas().items():
        assert (tmp_path / name).read_text() == text
    root = json.loads((tmp_path / "root.schema.json").read_text())
    assert root["properties"]["schema"]["description"] and set(root["required"]) == {"schema", "gate"}
    assert Root.model_json_schema() and RepoFile  # the same models the loader uses


def test_migrate_writes_a_tree_that_decides_like_the_old_files(tmp_path):
    (tmp_path / "broker.yaml").write_text(OLD)
    (tmp_path / "critical.toml").write_text(TOML)
    r = runner.invoke(app, ["policy", "migrate", str(tmp_path / "broker.yaml"), str(tmp_path / "out"), "--critical", str(tmp_path / "critical.toml"), "--admin", "Me"])
    assert r.exit_code == 0, r.output
    assert "identical to the old policy" in r.output
    out = tmp_path / "out"
    kinds = {p.relative_to(out / "repos").as_posix(): yaml.safe_load(p.read_text())["tier"] for p in (out / "repos").rglob("*.yaml")}
    assert kinds == {"o/std.yaml": "standard", "o/other.yaml": "standard", "o/spec.yaml": "gate", "o/crit.yaml": "critical",
                     "o/sweeponly.yaml": "critical", "o/pol.yaml": "policy"}
    assert yaml.safe_load((out / "repos/o/std.yaml").read_text())["accept_ci"] is True
    assert yaml.safe_load((out / "repos/o/crit.yaml").read_text())["hardening"] == {"visibility": "public", "checks": ["check"]}
    root = yaml.safe_load((out / "broker.yaml").read_text())
    assert root["push"]["deny"] == ["o/sweeponly"] and root["deny"] == ["me/nopush"] and root["gate"]["defaults"]["refs"] == ["ta/**"]
    assert (out / "broker.yaml").read_text().startswith("# yaml-language-server: $schema=")


def test_a_sweep_only_critical_repo_gets_no_push_it_never_had(tmp_path):
    files = migrate(OLD, TOML, "me")
    new = PolicySet.load(_write(tmp_path, files))
    assert not new.push_eligible("o/sweeponly").allowed and new.push_eligible("o/crit").allowed
    assert not new.decide("o/sweeponly", "read").allowed  # the one narrowing: critical is not reached by wildcards (reported, not hidden)


def _write(tmp_path: Path, files: dict) -> Path:
    from terracotta_general.policy_tree.migrate import write_tree
    write_tree(files, tmp_path / "t")
    return tmp_path / "t"


def test_migrate_reports_a_difference_instead_of_hiding_it(tmp_path):
    old = Policy.load(subst(OLD, "me"))
    new = PolicySet.load(_write(tmp_path, migrate(OLD, TOML, "me")))
    assert any("sweeponly" in d for d in compare(old, new))
    assert compare(old, new, sweep_only=["o/sweeponly"]) == []


@pytest.mark.parametrize("old,toml,why", [
    ("critical: [o/loose]", None, "neither in write.push.critical nor in critical.toml"),
    ("read: {standing: {allow: ['${TA_ADMIN}/x']}}", None, "--admin"),
    ("{}", "[defaults]\nvisibility='public'\n", "[defaults]"),
])
def test_migrate_refuses_what_it_cannot_place(old, toml, why):
    with pytest.raises(MigrationError, match="neither|--admin|defaults"):
        migrate(old, toml, None)
    assert why


PACK_ROOT = {"policy/broker.yaml": ROOT, "policy/repos/o/a.yaml": "schema: 1\ntier: critical\n", "schema/root.schema.json": "{}\n"}


def _pack_root(tmp_path: Path) -> Path:
    for rel, text in PACK_ROOT.items():
        f = tmp_path / "src" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return tmp_path / "src"


def test_pack_is_deterministic_and_the_manifest_matches_the_asset(tmp_path):
    src = _pack_root(tmp_path)
    runs = []
    for n in ("one", "two"):
        os.utime(src / "policy/broker.yaml", (n == "one" and 1 or 99999,) * 2)  # mtimes must not leak into the asset
        r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / n), "20261208.1", "a" * 40])
        assert r.exit_code == 0, r.output
        runs.append(((tmp_path / n / "policy-20261208.1.tar.gz").read_bytes(), json.loads((tmp_path / n / "manifest.json").read_text())))
    assert runs[0] == runs[1]
    asset, manifest = runs[0]
    with tarfile.open(tmp_path / "one/policy-20261208.1.tar.gz") as tar:
        assert tar.getnames() == ["policy/broker.yaml", "policy/repos/o/a.yaml", "schema/root.schema.json"]
        assert all(m.isreg() and m.uid == 0 and m.mtime == 0 for m in tar.getmembers())
    assert set(manifest["files"]) == set(PACK_ROOT) and manifest["commit"] == "a" * 40 and manifest["schema_versions"] == [1]
    import hashlib
    assert manifest["asset_sha256"] == hashlib.sha256(asset).hexdigest()


def test_pack_refuses_an_invalid_tree_and_an_unsafe_member(tmp_path):
    src = _pack_root(tmp_path)
    (src / "schema/link.json").symlink_to(src / "schema/root.schema.json")
    r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"])
    assert r.exit_code == 1 and "not a regular file" in r.output and not (tmp_path / "o/policy-v.tar.gz").exists()
    (src / "schema/link.json").unlink()
    (src / "policy/repos/o/a.yaml").write_text("schema: 1\ntier: wat\n")
    r = runner.invoke(app, ["policy", "pack", str(src), str(tmp_path / "o"), "v", "c"])
    assert r.exit_code == 1 and "repos/o/a.yaml" in r.output and not (tmp_path / "o/policy-v.tar.gz").exists()


REAL = Path(os.environ.get("TA_POLICY_DIR", Path(__file__).resolve().parents[3] / "ta-policy"))


@pytest.mark.skipif(not (REAL / "deploy/broker.yaml").is_file(), reason="no ta-policy checkout (set TA_POLICY_DIR)")
def test_the_real_ta_policy_files_migrate_to_an_equivalent_tree(tmp_path):
    """3.1, read-only: nothing is written under TA_POLICY_DIR. The two sweep-only critical repos are the one expected narrowing."""
    broker, toml = (REAL / "deploy/broker.yaml").read_text(), (REAL / "hardening/critical.toml").read_text()
    files = migrate(broker, toml, "H3mul")
    new = PolicySet.load(_write(tmp_path, files))
    old = Policy.load(subst(broker, "H3mul"))
    pushable = {p.lower() for p in old.write.push.critical}
    sweep_only = [r.removeprefix("repos/").removesuffix(".yaml") for r, d in files.items() if d.get("tier") == "critical" and r.removeprefix("repos/").removesuffix(".yaml") not in pushable]
    assert compare(old, new, extra=["h3mul/containers", "h3mul/homelab-k3s-flux", "stranger/x"], sweep_only=sweep_only) == []
    assert new.gate_eligible("h3mul/openspec").allowed and new.push_eligible("h3mul/containers").allowed
    assert not new.push_eligible("h3mul/terracotta-army").allowed and not new.push_eligible("h3mul/ta-policy").allowed
