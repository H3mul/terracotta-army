"""The policy tree: one schema-checked file per repo plus a root file (ta-policy-tree).

The models here are the only place a policy key is spelled (T9) and every field describes its behaviour (T10).
"""

from terracotta_general.policy_tree.models import RULES, RepoFile, Root, vocabulary

__all__ = ["RULES", "RepoFile", "Root", "vocabulary"]
