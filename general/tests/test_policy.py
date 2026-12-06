import pytest

from terracotta_general.policy import Policy, parse_ttl

YAML = """
read:
  standing:
    allow: ["Octo/*", "other/one"]
    deny: ["octo/secrets-*"]
  adhoc:
    allow: ["octo/*", "friend/*"]
    max_ttl: 4h
write:
  allow: ["octo/*"]
  deny: ["octo/prod"]
  max_ttl: 2h
  default_ttl: 30m
"""


@pytest.fixture
def pol():
    return Policy.load(YAML)


@pytest.mark.parametrize("v,s", [("90s", 90), ("30m", 1800), ("2h", 7200)])
def test_ttl(v, s):
    assert parse_ttl(v) == s


@pytest.mark.parametrize("v", ["", "0m", "1d", "1h30m", "-5m", "m30", "1.5h"])
def test_ttl_rejects(v):
    with pytest.raises(ValueError):
        parse_ttl(v)


def test_standing_case_insensitive_and_deny_wins(pol):
    assert pol.decide("OCTO/app", "standing").allowed
    assert not pol.decide("octo/secrets-x", "standing").allowed
    assert "secrets-*" in pol.decide("octo/secrets-x", "standing").reason
    assert not pol.decide("nobody/x", "standing").allowed


def test_adhoc_only_for_non_standing(pol):
    assert not pol.decide("octo/app", "read").allowed  # already standing
    assert pol.decide("friend/x", "read").allowed
    # standing deny also blocks ad hoc: a denied repo cannot be granted around the policy
    assert not pol.decide("octo/secrets-x", "read").allowed


def test_write_rules_and_ttl(pol):
    assert pol.decide("octo/app", "write").allowed
    assert not pol.decide("octo/prod", "write").allowed
    assert pol.clamp_ttl("write", None, "octo/app") == 1800
    assert pol.clamp_ttl("write", "10h", "octo/app") == 7200
    assert pol.clamp_ttl("write", "5m", "octo/app") == 300
    with pytest.raises(PermissionError):
        pol.clamp_ttl("write", "5m", "octo/prod")


def test_unknown_keys_and_bad_ttls_rejected():
    with pytest.raises(ValueError):
        Policy.load("read: {standing: {allw: []}}")
    with pytest.raises(ValueError):
        Policy.load("write: {default_ttl: 3h, max_ttl: 2h}")
    assert Policy.load("").decide("a/b", "standing").allowed is False  # empty = deny all


IMPLIED = """
read: {standing: {allow: ["octo/ta-policy"], deny: ["octo/secret"]}, implied: true}
write: {allow: ["octo/ta-policy"], deny: ["octo/frozen"], implied: true}
critical: ["octo/ta-policy", "octo/openspec", "octo/core-*"]
"""


def _bound(text=IMPLIED, repos=("elsewhere/x", "octo/new", "octo/secret", "octo/frozen", "octo/openspec", "octo/ta-policy", "octo/core-x")):
    return Policy.load(text).bind(lambda r: r.lower() in repos)


def test_installed_repo_is_implied_at_standing_and_write():
    p = _bound()
    assert "implied" in p.decide("octo/new", "standing").reason
    assert p.decide("OCTO/new", "write").allowed
    assert not p.decide("octo/other", "standing").allowed  # not installed


def test_implied_is_off_by_default_and_needs_the_install_info():
    assert not _bound(YAML).decide("elsewhere/x", "standing").allowed and not _bound(YAML).decide("elsewhere/x", "write").allowed
    assert not Policy.load(IMPLIED).decide("octo/new", "standing").allowed  # not bound: nothing is known


def test_deny_beats_implied():
    p = _bound()
    assert not p.decide("octo/secret", "standing").allowed
    assert not p.decide("octo/frozen", "write").allowed


def test_critical_repo_needs_an_exact_entry():
    p = _bound()
    assert not p.decide("octo/openspec", "standing").allowed       # installed, critical, no entry
    assert "critical" in p.decide("octo/openspec", "write").reason
    assert p.decide("octo/ta-policy", "standing").allowed and p.decide("octo/ta-policy", "write").allowed  # exact entry
    assert not p.decide("octo/core-x", "standing").allowed         # a glob in `critical` is honoured too


def test_a_wildcard_entry_does_not_reach_a_critical_repo():
    p = _bound("""
read: {standing: {allow: ["octo/*"]}, adhoc: {allow: ["octo/*"]}}
write: {allow: ["octo/*"]}
critical: ["octo/openspec"]
""")
    assert p.decide("octo/app", "standing").allowed and p.decide("octo/app", "write").allowed
    assert not p.decide("octo/openspec", "standing").allowed
    assert not p.decide("octo/openspec", "write").allowed
    assert not p.decide("octo/openspec", "read").allowed and not p.adhoc_permitted("octo/openspec")
