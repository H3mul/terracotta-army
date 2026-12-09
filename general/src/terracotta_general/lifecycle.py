"""The policy in force, and the emergency-stop flag.

The mounted policy file is `ta-policy`'s `broker.yaml`: a merge there is the approval, so a valid
file is applied as soon as `reload()` sees it. The last applied policy (with the stop flag) is kept
in a small state file so it survives a restart, and an invalid file never replaces it. A broker with
no state and no valid file denies everything.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import time
from collections.abc import Callable

from terracotta_general.policy import Policy, PolicyView
from terracotta_general.policy_tree.source import Applied, PolicySource


def digest(p: PolicyView) -> str:
    """Of the parsed policy, so comments and formatting changes are not a change. A release is named by its version."""
    return p.version() or hashlib.sha256(p.model_dump_json().encode()).hexdigest()[:12]


class Lifecycle:
    def __init__(self, state_path: str, policy_path: str, clock: Callable[[], float] = time.time, source: PolicySource | None = None):
        """`source`: the policy comes from releases (ta-policy-tree), not from `policy_path`. With none yet, everything is denied."""
        self._path, self._file, self._clock = pathlib.Path(state_path), pathlib.Path(policy_path), clock
        self._source: PolicySource | None = source
        self._seen: Applied | None = None  # the release in force, when there is a source
        self.applied_at: float | None = None
        self.invalid: tuple[float, str] | None = None  # (since, why) while the file is bad
        self.announced = 0.0  # when the invalid state was last put in the audit log
        self.pending = False  # a policy change whose revokes or refresh have not all succeeded yet
        self.suspended: list[int] = []  # installations `stop` suspended, so `resume` undoes only those
        try:
            saved = json.loads(self._path.read_text())
            text, self.stopped = saved["policy"], bool(saved["stopped"])
            self.suspended = [int(i) for i in saved.get("suspended", [])]
        except FileNotFoundError:
            text, self.stopped = "{}", False
        except (ValueError, KeyError, TypeError) as e:  # corrupt state is not silently reset
            raise SystemExit(f"state file {self._path} is unreadable: {e}") from None
        self.active: PolicyView
        if source is not None:  # the saved text is a single-file policy; a release is re-verified from the state volume instead
            self.active, self._active_text = Policy(), "{}"
            if source.start():
                self._take(source.applied)
            else:
                self.invalid = (self._clock(), source.error or "no policy yet")
            return
        try:
            self.active, self._active_text = Policy.load(text), text
        except (ValueError, TypeError) as e:
            # A policy saved by an older release can use keys this one removed. It is only a restart
            # fallback, so deny everything (the stop flag is kept) until `reload()` reads the file.
            self.active, self._active_text = Policy(), "{}"
            self.invalid = (self._clock(), f"saved policy no longer loads: {str(e).splitlines()[0]}")

    def policy(self) -> PolicyView:
        return self.active

    def _take(self, a: Applied | None) -> None:
        assert a is not None
        a.set.release = a.version
        self.active, self._seen = a.set, a

    def _reload_source(self) -> PolicyView | None:
        src = self._source
        assert src is not None
        a = src.applied
        self.invalid = (self.invalid[0] if self.invalid else self._clock(), src.error) if src.error and src.error.startswith("release ") else None
        if a is None:
            self.invalid = self.invalid or (self._clock(), src.error or "no policy yet")
            return None
        if a is self._seen:
            return None
        old = self.active
        self._take(a)
        self.applied_at = src.applied_at
        self.pending = True
        return old

    def reload(self) -> PolicyView | None:
        """Apply the policy file if it parses and differs; return the replaced policy, else None.

        An unreadable or invalid file keeps the last good policy and sets `invalid` (cleared by the
        next good read). From a source, "the file" is the source's last good release.
        """
        if self._source is not None:
            return self._reload_source()
        try:
            text = self._file.read_text()
            new = Policy.load(text)
        except (OSError, ValueError) as e:  # pydantic's ValidationError is a ValueError
            self.invalid = self.invalid or (self._clock(), str(e).splitlines()[0])
            return None
        self.invalid = None
        if digest(new) == digest(self.active):
            return None
        old, self.active, self._active_text = self.active, new, text
        self.applied_at = self._clock()
        self.pending = True
        self._try_save()  # in force either way; a failed save only costs the restart fallback
        return old

    def set_stopped(self, stopped: bool) -> bool:
        """Set the flag in memory first; False if it could not be saved (a restart would lose it)."""
        self.stopped = stopped
        return self._try_save()

    def set_suspended(self, ids: list[int]) -> bool:
        self.suspended = sorted(ids)
        return self._try_save()

    def _try_save(self) -> bool:
        try:
            self._save()
        except OSError:
            return False
        return True

    def _save(self) -> None:
        tmp = self._path.with_suffix(".tmp")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"policy": self._active_text, "stopped": self.stopped, "suspended": self.suspended}))
        os.replace(tmp, self._path)
