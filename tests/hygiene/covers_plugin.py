"""Collect-only plugin: writes every `@pytest.mark.covers(...)` to the file named by COVERS_OUT."""

import json
import os

import pytest


def pytest_collection_modifyitems(items):
    out = []
    for it in items:
        layer = "git" if it.path.name in ("test_gate_git.py", "test_gate_scope.py") else "unit"
        for m in it.iter_markers("covers"):
            out.append({"ids": list(m.args), "case": m.kwargs.get("case", "any"), "layer": layer, "test": it.nodeid})
    with open(os.environ["COVERS_OUT"], "w") as f:
        json.dump(out, f)


@pytest.hookimpl(trylast=True)
def pytest_collection_finish(session):
    pass
