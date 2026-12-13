"""Append-only, hash-chained audit log (JSON lines).

Each record carries `prev` (the previous record's hash) and its own `hash`.
Records can only be built from a fixed field set with plain values, and any
value that looks like a credential is refused, so a token cannot be logged by
accident.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import time
from collections.abc import Callable, Iterable
from typing import TextIO

GENESIS = "0" * 64
FIELDS = frozenset({
    "event", "request", "repo", "level", "ttl", "caller", "state", "reason",
    "expires", "status", "contract", "installation", "op", "ref", "old", "new", "entry", "widened", "uid", "version", "commit", "manifest",
})
_SECRETISH = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*KEY-----"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
)


def looks_like_credential(value: str) -> bool:
    """The filter that keeps tokens out of the audit log; the policy loader reuses it for annotation values (T11)."""
    return bool(_SECRETISH.search(value))


class AuditError(Exception):
    pass


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


class AuditLog:
    def __init__(self, *sinks: TextIO, clock: Callable[[], float] = time.time,
                 prev: str = GENESIS, seq: int = 0):
        self._sinks, self._clock, self._prev, self._seq = sinks, clock, prev, seq
        self.version: Callable[[], str | None] = lambda: None  # the policy release in force; every record carries it (ta-policy-tree 2.6)

    @property
    def head(self) -> tuple[int, str]:
        """(records so far, hash of the last one): note them elsewhere to detect a cut-off tail."""
        return self._seq, self._prev

    def write(self, event: str, **fields: str | int) -> dict:
        fields["event"] = event
        if "version" not in fields and (ver := self.version()):
            fields["version"] = ver[:64]
        for k, v in fields.items():
            if k not in FIELDS:
                raise AuditError(f"field {k!r} is not loggable")
            if not isinstance(v, str | int) or isinstance(v, bool):
                raise AuditError(f"field {k!r} must be str or int")
            if isinstance(v, str) and looks_like_credential(v):
                raise AuditError(f"field {k!r} looks like a credential; refusing to log")
        seq = self._seq + 1
        body = {"seq": seq, "ts": int(self._clock()), **fields}
        rec = {**body, "prev": self._prev, "hash": _digest(self._prev, body)}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        for s in self._sinks:
            s.write(line + "\n")
            s.flush()
        self._seq, self._prev = seq, str(rec["hash"])  # advance only once every sink has the record
        return rec


def verify(lines: Iterable[str]) -> int:
    """Check the chain. Returns the number of records; raises AuditError at the first break."""
    prev, n = GENESIS, 0
    for i, line in enumerate(l for l in lines if l.strip()):
        try:
            rec = json.loads(line)
            h = rec.pop("hash")
            p = rec.pop("prev")
        except (ValueError, KeyError):
            raise AuditError(f"record {i + 1}: malformed") from None
        if p != prev or _digest(p, rec) != h:
            raise AuditError(f"record {i + 1}: chain broken")
        prev, n = h, n + 1
    return n


def repair_tail(path: pathlib.Path) -> bool:
    """Cut a half-written final line (a crash or a full disk mid-record). True if the file changed.

    Only an unparseable last line with no newline is removed; damage anywhere else still fails
    verification and stops startup.
    """
    text = path.read_text()
    if not text or text.endswith("\n"):
        return False
    head, _, tail = text.rpartition("\n")
    try:
        json.loads(tail)
        fixed = text + "\n"  # complete record, only the newline is missing
    except ValueError:
        fixed = head + "\n" if head else ""
    path.write_text(fixed)
    return True


def resume_point(lines: list[str]) -> tuple[str, int]:
    """Verify an existing file and return (last hash, last seq) to continue its chain."""
    lines = [x for x in lines if x.strip()]
    if not lines:
        return GENESIS, 0
    verify(lines)
    last = json.loads(lines[-1])
    return last["hash"], last["seq"]


def unfinished(lines: Iterable[str]) -> list[dict]:
    """Mints and token revokes logged `started` with no `done`/`failed` for the same `op`.

    One that is still open when a later `start` record appears was cut off by a crash; one open at
    the end of the log may be in flight now or may have crashed with nothing after it.
    """
    open_: dict[str, dict] = {}
    out: list[dict] = []
    for line in (x for x in lines if x.strip()):
        rec = json.loads(line)
        if rec.get("event") == "start":
            out += [{**r, "crashed": True} for r in open_.values()]
            open_.clear()
        elif "op" in rec:
            if rec.get("state") == "started":
                open_[rec["op"]] = rec
            else:
                open_.pop(rec["op"], None)
    return out + [{**r, "crashed": False} for r in open_.values()]
