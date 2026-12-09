"""ta-policy-tree 2.2, 2.5, 6.1, 6.5, 10.2: the multi-document loader, kinds by directory, names, remotes and schema versions."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from factory import BROKER, repo_doc

from terracotta_general.policy_tree.loader import TreeError, load_tree


def dump(*docs: dict) -> str:
    return yaml.safe_dump_all(docs)


def tree(tmp_path: Path, files: dict[str, str], broker: str | None = None) -> Path:
    if broker != "none":  # "none": no broker document at all
        (tmp_path / "brokers").mkdir(exist_ok=True)
        (tmp_path / "brokers" / "git.yaml").write_text(dump(BROKER) if broker is None else broker)
    for rel, text in files.items():
        f = tmp_path / "repos" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return tmp_path


def problems(tmp_path: Path, files: dict[str, str], broker: str | None = None) -> list[str]:
    with pytest.raises(TreeError) as e:
        load_tree(tree(tmp_path, files, broker))
    return [str(p) for p in e.value.problems]


A = dump(repo_doc("o/a"))


def test_a_clean_tree_loads_and_is_keyed_by_remote_whatever_the_file_names_are(tmp_path):
    t = load_tree(tree(tmp_path, {"anything.yaml": A, "deep/er/b.yaml": dump(repo_doc("o/.github")), "c.yaml": dump(repo_doc("p-q/b.c"))}))
    assert sorted(t.repos) == ["o/.github", "o/a", "p-q/b.c"] and t.broker.metadata.name == "default"


def test_one_file_may_hold_several_documents(tmp_path):
    t = load_tree(tree(tmp_path, {"both.yaml": dump(repo_doc("o/a"), repo_doc("o/b"))}))
    assert sorted(t.repos) == ["o/a", "o/b"]


def test_an_empty_repos_dir_or_no_repos_dir_is_a_valid_tree(tmp_path):
    assert load_tree(tree(tmp_path, {})).repos == {}


@pytest.mark.parametrize("rel", ["a.yml", "a.yaml~", ".a.yaml.swp", ".gitkeep", "a.YAML"])
def test_a_file_that_is_not_yaml_is_an_error_not_ignored(tmp_path, rel):
    out = problems(tmp_path, {rel: A})
    assert len(out) == 1 and out[0].startswith(f"repos/{rel}:") and "only `.yaml`" in out[0]


def test_a_symlink_is_refused(tmp_path):
    t = tree(tmp_path, {"a.yaml": A})
    (t / "repos/b.yaml").symlink_to(t / "repos/a.yaml")
    assert any("symlink" in p for p in problems(tmp_path, {}, dump(BROKER)))


@pytest.mark.covers("repo-remote", case="refuse")
@pytest.mark.parametrize("remote", ["octo/a", "github.com/O/a", "gitlab.com/o/a", "github.com/o/*", "github.com/o", "github.com/o/a/b", "github.com/o/a.git", ""])
def test_repo_must_be_a_lowercase_host_qualified_github_remote(tmp_path, remote):
    out = problems(tmp_path, {"a.yaml": dump({**repo_doc("o/a"), "repo": remote})})
    assert any("[repo-remote]" in p for p in out), out


@pytest.mark.covers("repo-once", case="refuse")
def test_a_remote_is_claimed_once_across_files(tmp_path):
    out = problems(tmp_path, {"a.yaml": A, "b.yaml": dump({**repo_doc("o/a"), "metadata": {"name": "second"}})})
    assert any("[repo-once]" in p and "repos/b.yaml" in p for p in out), out


@pytest.mark.covers("name-once", case="refuse")
def test_a_name_is_used_once_per_kind(tmp_path):
    out = problems(tmp_path, {"a.yaml": A, "b.yaml": dump({**repo_doc("o/b"), "metadata": {"name": "o-a"}})})
    assert any("[name-once]" in p for p in out), out


@pytest.mark.covers("name-grammar", case="refuse")
@pytest.mark.parametrize("name", ["O-a", "a b", "-a", "", "a/b", "x" * 64])
def test_a_name_is_lowercase_and_plain(tmp_path, name):
    out = problems(tmp_path, {"a.yaml": dump({**repo_doc("o/a"), "metadata": {"name": name}})})
    assert any("metadata.name" in p for p in out), out


@pytest.mark.covers("kind-directory", case="refuse")
def test_a_kind_must_match_its_directory(tmp_path):
    out = problems(tmp_path, {"a.yaml": dump({**repo_doc("o/a"), "kind": "GitBroker"})})
    assert any("[kind-directory]" in p and "expected `GitRepo`" in p for p in out), out
    out = problems(tmp_path, {}, dump({**BROKER, "kind": "GitRepo"}))
    assert any("[kind-directory]" in p and "brokers/git.yaml" in p for p in out), out
    out = problems(tmp_path, {"a.yaml": dump({**repo_doc("o/a"), "kind": "Project"})})
    assert any("Project" in p for p in out), out


def test_every_document_is_reported_with_file_document_index_and_key_path(tmp_path):
    bad_ref = {**repo_doc("o/a"), "grants": {"push": {"allowed_refs": ["refs/tags/v1"]}}}
    out = problems(tmp_path, {
        "a.yaml": dump(repo_doc("o/ok"), bad_ref, {**repo_doc("o/b"), "bogus": 1}),
        "b.yaml": dump({**repo_doc("o/c"), "grants": {"push": {"limits": {"per_repo_per_day": 0}}}}),
        "d.yaml": "schema: 1\nkind: GitRepo\nrepo: [a\nx",
        "e.yaml": "schema: 1\nschema: 1\n",
        "f.yaml": "- a\n- b\n",
        "g.yaml": "",
    }, broker=dump({"schema": 1, "kind": "GitBroker", "metadata": {"name": "default"}}))
    text = "\n".join(out)
    assert "brokers/git.yaml: grants: required key is missing" in text and "brokers/git.yaml: notify: required key is missing" in text
    assert "repos/a.yaml: [1].grants.push.allowed_refs.0: " in text and "[ref-grammar]" in text
    assert "repos/a.yaml: [2].bogus: unknown key" in text
    assert "repos/b.yaml: grants.push.limits.per_repo_per_day: " in text
    assert "repos/d.yaml: not valid YAML (line " in text
    assert "duplicate key" in text and "repos/f.yaml" in text and "repos/g.yaml: the file holds no document" in text


@pytest.mark.covers("schema-version", case="refuse")
@pytest.mark.parametrize("schema", ["", "schema: 2\n", "schema: '1'\n", "schema: true\n", "schema: null\n"])
def test_a_missing_or_unknown_schema_is_refused_with_its_own_message(tmp_path, schema):
    body = "kind: GitRepo\nmetadata: {name: o-a}\nrepo: github.com/o/a\n"
    assert any("[schema-version]" in p for p in problems(tmp_path, {"a.yaml": schema + body}))


@pytest.mark.covers("schema-version", case="accept")
def test_schema_one_is_read(tmp_path):
    load_tree(tree(tmp_path, {"a.yaml": A}))


@pytest.mark.parametrize("entry", ["stray.txt", "other/f.yaml", ".hidden"])
def test_an_unknown_top_level_entry_is_an_error(tmp_path, entry):
    t = tree(tmp_path, {})
    f = t / entry
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("x")
    assert any(p.startswith(entry.split("/")[0] + ": unknown entry") for p in problems(tmp_path, {}))


def test_a_symlinked_repos_dir_or_root_file_is_refused(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "a.yaml").write_text(A)
    t = tmp_path / "t"
    t.mkdir()
    (t / "brokers").mkdir()
    (t / "brokers" / "git.yaml").write_text(dump(BROKER))
    (t / "repos").symlink_to(real)
    assert any("repos: a symlink" in p for p in problems(t, {}))


@pytest.mark.covers("broker-once", case="refuse")
def test_a_family_has_one_broker_document(tmp_path):
    out = problems(tmp_path, {}, dump(BROKER, {**BROKER, "metadata": {"name": "two"}}))
    assert any("[broker-once]" in p and "brokers/git.yaml" in p for p in out), out
    t = tree(tmp_path, {})
    (t / "brokers" / "more.yaml").write_text(dump({**BROKER, "metadata": {"name": "other"}}))
    with pytest.raises(TreeError) as e:
        load_tree(t)
    assert any("brokers/more.yaml" in str(p) and "brokers/git.yaml" in str(p) and "[broker-once]" in str(p) for p in e.value.problems)


@pytest.mark.covers("broker-once", case="accept")
def test_one_broker_document_in_any_file_name_loads(tmp_path):
    t = tmp_path / "t"
    (t / "brokers").mkdir(parents=True)
    (t / "brokers" / "whatever.yaml").write_text(dump(BROKER))
    assert load_tree(t).broker is not None


def test_a_tree_with_no_broker_document_loads_and_its_family_is_off(tmp_path):
    from terracotta_general.policy_tree.policyset import PolicySet
    t = tree(tmp_path, {"a.yaml": A}, "none")
    assert load_tree(t).broker is None
    p = PolicySet.load(t)  # members alone grant nothing without a GitBroker (T12)
    assert not p.decide_read("o/a").allowed and not p.gate_eligible("o/a").allowed and not p.repos


def test_a_broker_file_directly_under_the_root_is_an_unknown_entry(tmp_path):
    t = tree(tmp_path, {})
    (t / "broker.yaml").write_text(dump(BROKER))
    out = problems(t, {})
    assert any("broker.yaml: unknown entry" in p for p in out), out
