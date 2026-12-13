import os

import pytest


@pytest.fixture(autouse=True)
def _clean_pod_env(monkeypatch):
    """The pod sets TA_*, TG_* and WS_* variables; tests must not depend on or leak into them."""
    for k in [k for k in os.environ if k.startswith(("TA_", "TG_", "WS_"))]:
        monkeypatch.delenv(k)
