"""The read-token ledger forgets tokens GitHub has already killed, so a long-lived broker never wedges on them."""

import asyncio
import io
import json

from fake_github import FakeGitHub, new_keypair

from terracotta_general.audit import AuditLog
from terracotta_general.github import App, Token
from terracotta_general.ledger import EXPIRED_GRACE, Ledger

PRIV, PUB = new_keypair()
NOW = 1_800_000_000.0


def make(tmp_path, tokens: dict[str, float]):
    """A ledger file already holding `tokens` (value -> expires_at), as a restarted broker finds it."""
    fake = FakeGitHub(PUB, {1: ("octo", ["a"])})
    path = tmp_path / "read-tokens.json"
    path.write_text(json.dumps({f"t:{i}": {"token": v, "expires_at": e} for i, (v, e) in enumerate(tokens.items())}))
    app = App(fake.client_id, PRIV, fake.client(), audit=AuditLog(io.StringIO()))
    return fake, path, Ledger(str(path), app, AuditLog(io.StringIO()), clock=lambda: NOW)


def test_expired_tokens_are_dropped_without_calling_github(tmp_path):
    fake, path, ledger = make(tmp_path, {"ghs_old1": NOW - 3600, "ghs_old2": NOW - EXPIRED_GRACE})
    fake.revoke_status = 500  # any call to GitHub would leave them pending
    asyncio.run(ledger.sweep())
    assert ledger.pending() == 0 and json.loads(path.read_text()) == {}


def test_live_tokens_are_still_revoked_and_kept_on_failure(tmp_path):
    fake, path, ledger = make(tmp_path, {"ghs_live": NOW + 600, "ghs_old": NOW - 3600})
    fake.revoke_status = 500
    asyncio.run(ledger.sweep())
    assert list(json.loads(path.read_text())) == ["t:0"] and ledger.pending() == 1  # live one stays queued


def test_sweep_drops_expired_tokens_that_were_never_released(tmp_path):
    """A long-running broker: a held token that outlived its ttl leaves the file even if nobody released it."""
    _, path, ledger = make(tmp_path, {"ghs_x": NOW - 3600})
    ledger._due.clear()
    asyncio.run(ledger.sweep())
    assert json.loads(path.read_text()) == {}


def test_revoke_answering_401_counts_as_gone(tmp_path):
    fake, path, ledger = make(tmp_path, {"ghs_live": NOW + 600})
    fake.revoke_status = 401  # e.g. the installation was suspended: GitHub rejects its tokens
    asyncio.run(ledger.sweep())
    assert ledger.pending() == 0 and json.loads(path.read_text()) == {}


def test_revoke_answering_500_is_still_retried(tmp_path):
    fake, _, ledger = make(tmp_path, {"ghs_live": NOW + 600})
    fake.revoke_status = 500
    asyncio.run(ledger.sweep())
    assert ledger.pending() == 1
