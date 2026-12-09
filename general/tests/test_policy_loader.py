"""ta-policy-tree 2.2, 2.5, 6.1, 6.5: the tree loader's path rules, per-file errors and schema versions."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

from terracotta_general.policy import Policy
from terracotta_general.policy_tree.loader import TreeError, load_tree

ROOT = "schema: 1\ngate: {defaults: {refs: [ta/**], protected: [$default], force: false, delete: false}}\n"
GATE = "schema: 1\ntier: gate\n"


def tree(tmp_path: Path, files: dict[str, str], root: str | None = ROOT) -> Path:
    if root is not None:
        (tmp_path / "broker.yaml").write_text(root)
    for rel, text in files.items():
        f = tmp_path / "repos" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return tmp_path


def problems(tmp_path: Path, files: dict[str, str], root: str | None = ROOT) -> list[str]:
    with pytest.raises(TreeError) as e:
        load_tree(tree(tmp_path, files, root))
    return [str(p) for p in e.value.problems]


def test_a_clean_tree_loads_and_is_keyed_by_path(tmp_path):
    t = load_tree(tree(tmp_path, {"o/a.yaml": GATE, "o/.github.yaml": GATE + "repo: o/.github\n", "p-q/b.c.yaml": "schema: 1\ntier: critical\n"}))
    assert sorted(t.repos) == ["o/.github", "o/a", "p-q/b.c"]
    assert t.repos["o/a"].tier == "gate"


def test_an_empty_repos_dir_or_no_repos_dir_is_a_valid_tree(tmp_path):
    assert load_tree(tree(tmp_path, {})).repos == {}


@pytest.mark.parametrize("rel", ["O/a.yaml", "o/A.yaml", "o/a.YAML", "o/a.yml", "o/a.yaml~", "o/.a.yaml.swp", "o/.gitkeep", "o/..yaml", "o/...yaml", "o/a.git.yaml", "a.yaml", "o/x/a.yaml", "o/a b.yaml", "-o/a.yaml"])
def test_a_path_that_is_not_a_lowercase_repo_file_is_an_error_not_ignored(tmp_path, rel):
    out = problems(tmp_path, {rel: GATE})
    assert len(out) == 1 and out[0].startswith(f"repos/{rel}:")


def test_a_symlink_is_refused(tmp_path):
    t = tree(tmp_path, {"o/a.yaml": GATE})
    (t / "repos/o/b.yaml").symlink_to(t / "repos/o/a.yaml")
    assert any("symlink" in p for p in problems(tmp_path, {}, None))


def test_repo_key_must_equal_the_path(tmp_path):
    assert any("does not match the path 'o/a'" in p for p in problems(tmp_path, {"o/a.yaml": GATE + "repo: o/b\n"}))
    assert any("lowercase" in p for p in problems(tmp_path, {"o/a.yaml": GATE + "repo: O/a\n"}))


def test_every_file_is_reported_with_file_and_key_path_before_anything_else(tmp_path):
    out = problems(tmp_path, {
        "o/a.yaml": "schema: 1\ntier: gate\nrefs: [refs/tags/v1]\nbogus: 1\n",
        "o/b.yaml": "schema: 1\ntier: standard\nper_repo_per_day: 0\n",
        "o/c.yaml": "schema: 1\ntier: wat\n",
        "o/d.yaml": "schema: 1\ntier: gate\nrefs: [a\nx",
        "o/e.yaml": "schema: 1\nschema: 1\n",
        "o/f.yaml": "- a\n- b\n",
    }, root="schema: 1\n")
    text = "\n".join(out)
    assert "broker.yaml: gate: required key is missing" in text
    assert "repos/o/a.yaml: refs.0: " in text and "[ref-grammar]" in text
    assert "repos/o/a.yaml: bogus: unknown key" in text
    assert "repos/o/b.yaml: per_repo_per_day: " in text
    assert "repos/o/c.yaml: " in text
    assert "repos/o/d.yaml: not valid YAML (line " in text
    assert "duplicate key" in text and "repos/o/f.yaml" in text
    assert len(out) >= 8


@pytest.mark.covers("schema-version", case="refuse")
@pytest.mark.parametrize("head", ["", "schema: 2\n", "schema: '1'\n", "schema: true\n", "schema: null\n"])
def test_a_missing_or_unknown_schema_is_refused_with_its_own_message(tmp_path, head):
    body = ROOT.removeprefix("schema: 1\n")
    assert any("[schema-version]" in p for p in problems(tmp_path, {"o/a.yaml": head + "tier: gate\n"}, root=head + body))


@pytest.mark.covers("schema-version", case="accept")
def test_schema_one_is_read(tmp_path):
    load_tree(tree(tmp_path, {"o/a.yaml": GATE}))


def test_legacy_keys_are_migrated_inside_the_model_not_by_the_loader():
    """6.1: `apps:` renames, removed write keys refuse, no raw-dict code outside the model."""
    with pytest.warns(UserWarning, match="github_apps"):
        assert Policy.load("apps: {reader: {client_id: r}}").github_apps.reader.client_id == "r"
    with pytest.raises(ValueError, match=r"write\.allow, write\.max_ttl removed"):
        Policy.load("write: {allow: [o/a], max_ttl: 1h}")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        Policy.load("github_apps: {reader: {client_id: r}}")


@pytest.mark.parametrize("entry", ["stray.txt", "other/f.yaml", ".hidden"])
def test_an_unknown_top_level_entry_is_an_error(tmp_path, entry):
    t = tree(tmp_path, {})
    f = t / entry
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("x")
    assert any(p.startswith(entry.split("/")[0] + ": unknown entry") for p in problems(tmp_path, {}, None))


def test_a_symlinked_repos_dir_or_root_file_is_refused(tmp_path):
    real = tmp_path / "elsewhere"
    (real / "o").mkdir(parents=True)
    (real / "o/a.yaml").write_text(GATE)
    t = tmp_path / "t"
    t.mkdir()
    (t / "broker.yaml").write_text(ROOT)
    (t / "repos").symlink_to(real)
    assert any("repos: a symlink" in p for p in problems(t, {}, None))
