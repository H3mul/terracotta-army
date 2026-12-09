"""ta-policy-tree 6.6, T9: policy keys are spelled in the models only.

Two checks over `general/src`, both AST:
1. A dotted policy key path inside a string constant (a message, a Problem key) must be written through `path(Model, "a.b")`, which
   checks it against the models, or carry a `# policy-key: <why>` comment on its line. Docstrings are prose and exempt.
2. In a module that imports the policy models, a bare policy key used as `.get("key")` or `["key"]` on a raw-looking dict (`data`,
   `raw`, `cfg`, `doc`, `toml`) is refused: read the model's attribute instead. (A heuristic: JSON answers of our own HTTP API use the same
   words and are not policy.)
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from terracotta_general.policy_tree.models import (
    GitBroker,
    GitRepo,
    key_paths,
    vocabulary,
)

SRC = Path(__file__).resolve().parents[2] / "general/src/terracotta_general"
# The models themselves may spell them.
ALLOWED = {"policy.py", "policy_tree/models.py"}
# `annotations` are notes for people and tools (T11): nothing may branch on them, so only the models and the operator display name them.
DISPLAY = {"cli.py"}
RAW_NAMES = {"data", "raw", "cfg", "doc", "toml"}
MARK = re.compile(r"#\s*policy-key:")


def key_sets() -> tuple[set[str], set[str]]:
    keys = {k.split(".", 1)[1] for k in vocabulary()["key"] if "." in k} | set(key_paths(GitBroker)) | set(key_paths(GitRepo))
    return {k for k in keys if "." in k}, {k.rsplit(".", 1)[-1] for k in keys}


def docstring_nodes(tree: ast.AST) -> set[int]:
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and n.body and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant) and isinstance(n.body[0].value.value, str):
            out.add(id(n.body[0].value))
    return out


def problems(path: Path, text: str, dotted: set[str], leaves: set[str]) -> list[str]:
    tree, lines, out = ast.parse(text), text.splitlines(), []
    docs = docstring_nodes(tree)
    inside_path = {id(a) for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "path" for a in n.args}
    marked = lambda n: bool(MARK.search(lines[n.lineno - 1]))
    for n in ast.walk(tree):
        plain = isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and id(n) not in inside_path and not marked(n)
        if plain and (hit := next((d for d in sorted(dotted, key=len, reverse=True) if re.search(rf"(?<![\w.]){re.escape(d)}(?![\w])", n.value)), None)):  # type: ignore[attr-defined]
            out.append(f"{path}:{n.lineno}: {hit!r} is spelled in a string: build it with path(Model, {hit!r}) or mark `# policy-key: why`")
        key = recv = None
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
            key, recv = n.slice.value, n.value
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args and isinstance(n.args[0], ast.Constant):
            key, recv = n.args[0].value, n.func.value
        if isinstance(key, str) and key in leaves and isinstance(recv, ast.Name) and recv.id in RAW_NAMES and not marked(n):
            out.append(f"{path}:{n.lineno}: bare policy key {key!r} read from a raw dict: use the model's attribute or mark `# policy-key: why`")
    return out


def test_no_hand_spelled_policy_keys_outside_the_models():
    dotted, leaves = key_sets()
    found = []
    for f in sorted(SRC.rglob("*.py")):
        rel = f.relative_to(SRC).as_posix()
        if rel not in ALLOWED:
            found += problems(Path(rel), f.read_text(), dotted, leaves)
    assert not found, "\n" + "\n".join(found)


def annotation_reads(path: Path, text: str) -> list[str]:
    """T11: an enforcement module (anything but the models and the display) may not read `.annotations` or `["annotations"]`."""
    out = []
    for n in ast.walk(ast.parse(text)):
        if (isinstance(n, ast.Attribute) and n.attr == "annotations") or (isinstance(n, ast.Constant) and n.value == "annotations"):
            out.append(f"{path}:{n.lineno}: `annotations` read: they are notes, never decisive (T11)")
    return out


def test_no_enforcement_module_reads_annotations():
    found = []
    for f in sorted(SRC.rglob("*.py")):
        rel = f.relative_to(SRC).as_posix()
        if rel not in ALLOWED | DISPLAY:
            found += annotation_reads(Path(rel), f.read_text())
    assert not found, "\n" + "\n".join(found)
    assert len(annotation_reads(Path("m.py"), "x = repo.metadata.annotations\ny = doc['annotations']\nz = 1\n")) == 2  # the lint catches what it is for


def test_the_lint_catches_what_it_is_for():
    dotted, leaves = key_sets()
    bad = 'msg = "put grants.push.allowed_refs in the policy"\nx = data.get("grants")\ny = raw["notify"]\nok = path(GitBroker, "grants.push.allowed_refs")\nz = other.get("grants")\nm = "grants.push.allowed_refs"  # policy-key: legacy\n'
    out = problems(Path("m.py"), bad, dotted, leaves)
    assert len(out) == 3 and "grants.push.allowed_refs" in out[0] and "'grants'" in out[1] and "'notify'" in out[2], out
    assert problems(Path("m.py"), '"""grants.push.allowed_refs in a docstring is prose."""\n', dotted, leaves) == []
