"""The audit events the gate writes (G11), one record per ref command. Each id is named by a test (G13)."""

GATE_EVENTS: dict[str, str] = {
    "gate-push": "a ref update accepted and pushed to GitHub (repo, ref, old, new, caller, entry: the `refs` entry that allowed it, widened: 1 when the base `ta/**` profile would have refused it)",
    "gate-refused": "a ref update refused by a validator rule (reason carries the rule id)",
    "gate-upstream-refused": "GitHub or the compare-and-swap refused a validated update",
    "gate-evict": "a cached repo removed to stay under the size cap",
    "gate-budget-reset": "the push counters cleared by the operator over the gate's control socket (repo: one repo or `all`, uid: the caller's, reason: how many counted pushes were cleared)",
    "gate-pr": "a pull request opened through the gate (repo, ref, caller)",
}
