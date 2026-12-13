"""ta-git-gate 7.13: the broker's dry run against the real gate."""

import pytest

from terracotta_general.gate.dryrun import dry_run

from .conftest import git
from .test_gate_scope import STORE, put

pytestmark = pytest.mark.gate_policy(STORE)


@pytest.mark.parametrize("ref,path,force", [
    ("ta/ok", "export/a", False),        # allowed
    ("ta/out", "src/a", False),          # outside `paths`
    ("main", "export/a", False),         # the repo's own `main` entry
    ("main", "src/a", False),            # `main`, outside `paths`
    ("release/1", "export/a", False),    # no entry opens it
    ("ta/ok", "export/a", True),         # `allow_force: false`: a forced update is refused
])
def test_the_broker_dry_run_gives_the_gates_verdict_for_the_same_push(gate, ref, path, force):
    """ta-git-gate 7.13: the dry run's verdict equals the real gate's, rule id included."""
    if force:  # make the update non-fast-forward: push once, then rewrite it
        put(gate, path)
        assert gate.push(f"HEAD:refs/heads/{ref}").returncode == 0
        git("reset", "-q", "--hard", "HEAD~1", cwd=gate.ws)
    put(gate, path)
    r = gate.push(f"HEAD:refs/heads/{ref}", *(["--force"] if force else []))
    v = dry_run(STORE, ref, "main", [path], force=force)
    assert v.ok == (r.returncode == 0), (v, r.stderr)
    if not v.ok:
        assert v.rule in r.stderr
