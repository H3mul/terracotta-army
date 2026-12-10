"""ta-policy-tree 14.1, 14.2 (T13): the WorkspaceTool kind: grammar, the tree, and the list the broker serves."""

from __future__ import annotations

import pytest
import yaml
from factory import write_tree
from pydantic import ValidationError

from terracotta_general.policy_tree import PolicySet, TreeError, load_tree
from terracotta_general.policy_tree.models import ToolPin, WorkspaceTool


def doc(name="shellcheck", **pin):
    p = {"backend": "aqua", "tool": "koalaman/shellcheck", "version": "0.10.0", **pin}
    return {"schema": 1, "kind": "WorkspaceTool", "metadata": {"name": name}, "pin": p}


def put(tmp_path, *docs, file="t.yaml"):
    write_tree(tmp_path)
    d = tmp_path / "workspace-tools"
    d.mkdir(exist_ok=True)
    (d / file).write_text("---\n".join(yaml.safe_dump(x) for x in docs))
    return tmp_path


@pytest.mark.covers("tool-version", case="accept")
@pytest.mark.parametrize("v", ["0.10.0", "1", "2.3.4-rc.1", "20240101", "1.2.3+build"])
def test_exact_versions_are_accepted(v):
    assert ToolPin(backend="aqua", tool="a/b", version=v).version == v


@pytest.mark.covers("tool-version", case="refuse")
@pytest.mark.parametrize("v", ["latest", "lts", "^1.2", "~1.2", ">=1", "*", "1.x", "v1.2.3", "", "1 2", "1;rm"])
def test_ranges_and_moving_tags_are_refused(v):
    with pytest.raises(ValidationError, match="tool-version"):
        ToolPin(backend="aqua", tool="a/b", version=v)


@pytest.mark.covers("tool-name", case="accept")
@pytest.mark.parametrize("backend,tool", [("aqua", "koalaman/shellcheck"), ("github", "a/b.c"), ("npm", "pyright"), ("npm", "@scope/pkg"), ("pipx", "black")])
def test_names_the_backend_takes_are_accepted(backend, tool):
    ToolPin(backend=backend, tool=tool, version="1", sha256={"linux-x64": "0" * 64} if backend == "github" else {})


@pytest.mark.covers("tool-name", case="refuse")
@pytest.mark.parametrize("backend,tool", [("aqua", "shellcheck"), ("aqua", "a/b/c"), ("npm", "Pyright"), ("npm", "a b"), ("pipx", "x;y"), ("pipx", "--index-url=x"), ("aqua", "../x/y"), ("npm", "$(id)")])
def test_names_that_could_smuggle_an_argument_or_a_path_are_refused(backend, tool):
    with pytest.raises(ValidationError, match="tool-name"):
        ToolPin(backend=backend, tool=tool, version="1")


def test_asdf_and_other_backends_are_not_accepted():
    with pytest.raises(ValidationError):
        ToolPin(backend="asdf", tool="a/b", version="1")


@pytest.mark.covers("tool-checksum", case="refuse")
def test_github_needs_a_checksum_and_a_checksum_must_be_hex():
    with pytest.raises(ValidationError, match="tool-checksum"):
        ToolPin(backend="github", tool="a/b", version="1")
    for bad in ({"linux-x64": "abc"}, {"linux-x64": "A" * 64}, {"plan9-x64": "a" * 64}):
        with pytest.raises(ValidationError, match="tool-checksum"):
            ToolPin(backend="github", tool="a/b", version="1", sha256=bad)
    with pytest.raises(ValidationError, match="only for the github backend"):
        ToolPin(backend="npm", tool="p", version="1", sha256={"linux-x64": "a" * 64})


@pytest.mark.covers("tool-checksum", case="accept")
def test_a_checksum_per_platform_is_accepted():
    p = ToolPin(backend="github", tool="a/b", version="1", sha256={"linux-x64": "a" * 64, "linux-arm64": "b" * 64})
    assert p.spec == "github:a/b"


@pytest.mark.covers("tool-once", "name-once", case="refuse")
def test_one_version_per_tool_and_unique_names(tmp_path):
    with pytest.raises(TreeError, match="tool-once"):
        load_tree(put(tmp_path, doc("a"), doc("b", version="0.9.0")))
    with pytest.raises(TreeError, match="name-once"):
        load_tree(put(tmp_path, doc("a"), doc("a", tool="x/y")))


def test_a_tool_document_belongs_in_workspace_tools(tmp_path):
    write_tree(tmp_path)
    (tmp_path / "repos" / "stray.yaml").write_text(yaml.safe_dump(doc()))
    with pytest.raises(TreeError, match="kind-directory"):
        load_tree(tmp_path)


def test_the_set_serves_a_sorted_list_and_a_tree_without_tools_serves_none(tmp_path):
    assert PolicySet.load(write_tree(tmp_path / "none")).workspace_tools() == []
    ps = PolicySet.load(put(tmp_path / "some", doc("zz", tool="z/z"), doc("shellcheck")))
    got = ps.workspace_tools()
    assert [t["spec"] for t in got] == ["aqua:koalaman/shellcheck", "aqua:z/z"]
    assert got[0] == {"name": "shellcheck", "spec": "aqua:koalaman/shellcheck", "version": "0.10.0", "sha256": {}}
    assert "shellcheck" in ps.model_dump_json()  # a change of tools is a change of the policy digest


def test_a_workspace_tool_has_no_authority_over_git():
    assert not hasattr(WorkspaceTool, "grants")
