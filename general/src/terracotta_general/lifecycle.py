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

from terracotta_general.policy import Policy


def digest(p: Policy) -> str:
    """Of the parsed policy, so comments and formatting changes are not a change."""
    return hashlib.sha256(p.model_dump_json().encode()).hexdigest()[:12]


class Lifecycle:
    def __init__(self, state_path: str, policy_path: str):
        self._path, self._file = pathlib.Path(state_path), pathlib.Path(policy_path)
        self.applied_at: float | None = None
        self.invalid: tuple[float, str] | None = None  # (since, why) while the file is bad
        try:
            saved = json.loads(self._path.read_text())
            self.active = Policy.load(saved["policy"])
            self._active_text = saved["policy"]
            self.stopped = bool(saved["stopped"])
        except FileNotFoundError:
            self.active, self._active_text, self.stopped = Policy(), "{}", False
        except (ValueError, KeyError, TypeError) as e:  # corrupt state is not silently reset
            raise SystemExit(f"state file {self._path} is unreadable: {e}") from None

    def policy(self) -> Policy:
        return self.active

    def reload(self) -> Policy | None:
        """Apply the policy file if it parses and differs; return the replaced policy, else None.

        An unreadable or invalid file keeps the last good policy and sets `invalid` (cleared by the
        next good read).
        """
        try:
            text = self._file.read_text()
            new = Policy.load(text)
        except (OSError, ValueError) as e:  # pydantic's ValidationError is a ValueError
            self.invalid = self.invalid or (time.time(), str(e).splitlines()[0])
            return None
        self.invalid = None
        if digest(new) == digest(self.active):
            return None
        old, self.active, self._active_text = self.active, new, text
        self.applied_at = time.time()
        self._save()
        return old

    def set_stopped(self, stopped: bool) -> None:
        self.stopped = stopped
        self._save()

    def _save(self) -> None:
        tmp = self._path.with_suffix(".tmp")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"policy": self._active_text, "stopped": self.stopped}))
        os.replace(tmp, self._path)
