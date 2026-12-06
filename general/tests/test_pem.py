import pytest
from fake_github import new_keypair

from terracotta_general.github import check_key, normalize_pem

PRIV, _ = new_keypair()


def test_a_wellformed_key_is_unchanged_and_signs():
    assert normalize_pem(PRIV).strip() == PRIV.strip()
    check_key(normalize_pem(PRIV))


@pytest.mark.parametrize("mangle", [
    lambda p: " ".join(p.split()),           # newlines became spaces
    lambda p: p.strip().replace("\n", "\\n"),  # newlines became a literal backslash-n
    lambda p: "\n" + p + "\n\n",
])
def test_a_key_that_lost_its_line_breaks_is_repaired(mangle):
    fixed = normalize_pem(mangle(PRIV))
    assert fixed.strip() == PRIV.strip()
    check_key(fixed)


def test_garbage_fails_without_quoting_it():
    with pytest.raises(ValueError, match="not a usable RSA private key") as e:
        check_key("not a key SECRETBYTES")
    assert "SECRETBYTES" not in str(e.value)


def test_parse_ts_accepts_githubs_expiry_shapes():
    from terracotta_general.github import _parse_ts
    assert _parse_ts("2026-12-06T07:30:00Z") == _parse_ts("2026-12-06 07:30:00 UTC") == _parse_ts("2026-12-06T00:30:00.000-07:00") == _parse_ts("2026-12-06T07:30:00.000Z")
