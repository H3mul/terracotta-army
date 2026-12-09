import io

import pytest

from terracotta_general.audit import AuditError, AuditLog, verify
from terracotta_general.gate.events import GATE_EVENTS

SHA_A, SHA_B = "a" * 40, "b" * 40


def test_gate_records_carry_refs_and_shas_and_the_chain_verifies():
    buf = io.StringIO()
    log = AuditLog(buf, clock=lambda: 1.0)
    log.write("gate-push", repo="o/r", ref="refs/heads/ta/x", old=SHA_A, new=SHA_B, caller="ws")
    log.write("gate-refused", repo="o/r", ref="refs/heads/main", old=SHA_A, new=SHA_B, caller="ws", reason="ref-allowed")
    log.write("gate-evict", repo="o/old", reason="cache over cap")
    assert verify(buf.getvalue().splitlines()) == 3


def test_a_token_in_a_gate_field_is_still_refused():
    log = AuditLog(io.StringIO())
    with pytest.raises(AuditError):
        log.write("gate-push", repo="o/r", ref="refs/heads/ta/x", reason="ghs_" + "a" * 36)


def test_event_table_is_the_gate_vocabulary():
    assert {"gate-push", "gate-refused", "gate-upstream-refused"} <= set(GATE_EVENTS)
