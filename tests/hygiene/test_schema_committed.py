"""schema/ is generated from the models and committed: a tag's URL is the schema of exactly that engine (ta-policy-tree 12.1)."""

import pathlib

from terracotta_general.policy_tree.pack import schemas

SCHEMA = pathlib.Path(__file__).parents[2] / "schema"


def test_committed_schemas_match_the_models():
    want = schemas()
    assert {p.name for p in SCHEMA.glob("*.json")} == set(want)
    for name, text in want.items():
        assert (SCHEMA / name).read_text() == text, f"schema/{name} is stale: terracotta-general policy schema schema"
