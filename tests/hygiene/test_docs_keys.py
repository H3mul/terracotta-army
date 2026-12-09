"""ta-policy-tree 6.15: a policy key path written in the docs exists in the schema, and the removed layout is not described as current."""

import pathlib
import re

from terracotta_general.policy_tree.models import vocabulary

ROOT = pathlib.Path(__file__).parents[2]
DOCS = ["README.md", "docs/general.md", "docs/runbook.md", "workspace/AGENTS.md"]
ROOTS = ("grants.", "notify.", "metadata.", "github_apps.")
REMOVED = re.compile(r"^(write\.|read\.(standing|adhoc|implied)|critical$|accept_ci|ci_merge)")


def keys_in(text: str) -> list[str]:
    return re.findall(r"`([a-z_][a-z_.]*[a-z_])`", text)


def test_docs_name_only_keys_the_schema_has_and_none_that_were_removed():
    known = {k.split(".", 1)[1] for k in vocabulary()["key"]}  # "broker.grants.read" and "repo.grants.read" both give "grants.read"
    bad = []
    for name in DOCS:
        for k in keys_in((ROOT / name).read_text()):
            if k.startswith(ROOTS) and k not in known:
                bad.append(f"{name}: `{k}` is not a policy key")
            if REMOVED.match(k):
                bad.append(f"{name}: `{k}` is a removed key")
    assert not bad, "\n".join(bad)
