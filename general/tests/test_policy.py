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
  deny: ["octo/prod"]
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


def test_read_ttl_is_clamped(pol):
    assert pol.clamp_ttl("read", None, "friend/x") == 4 * 3600
    assert pol.clamp_ttl("read", "10h", "friend/x") == 4 * 3600
    assert pol.clamp_ttl("read", "5m", "friend/x") == 300
    with pytest.raises(PermissionError):
        pol.clamp_ttl("read", "5m", "nobody/x")


@pytest.mark.parametrize("key", ["allow: [a/b]", "implied: true", "permissions: [contents]", "max_ttl: 2h", "default_ttl: 30m"])
def test_the_approved_write_tier_keys_are_gone(key):
    with pytest.raises(ValueError, match="D22"):
        Policy.load("write: {" + key + "}")  # the approved tier was removed with the Admin App


def test_unknown_keys_and_bad_ttls_rejected():
    with pytest.raises(ValueError):
        Policy.load("read: {standing: {allw: []}}")
    with pytest.raises(ValueError):
        Policy.load("read: {adhoc: {max_ttl: 3d}}")
    assert Policy.load("").decide("a/b", "standing").allowed is False  # empty = deny all


IMPLIED = """
read: {standing: {allow: ["octo/ta-policy"], deny: ["octo/secret"]}, implied: true}
critical: ["octo/ta-policy", "octo/openspec", "octo/core-*"]
"""


def _bound(text=IMPLIED, repos=("elsewhere/x", "octo/new", "octo/secret", "octo/frozen", "octo/openspec", "octo/ta-policy", "octo/core-x")):
    return Policy.load(text).bind(lambda r: r.lower() in repos)


def test_installed_repo_is_implied_at_standing():
    p = _bound()
    assert "implied" in p.decide("octo/new", "standing").reason
    assert not p.decide("octo/other", "standing").allowed  # not installed


def test_implied_is_off_by_default_and_needs_the_install_info():
    assert not _bound(YAML).decide("elsewhere/x", "standing").allowed
    assert not Policy.load(IMPLIED).decide("octo/new", "standing").allowed  # not bound: nothing is known


def test_deny_beats_implied():
    p = _bound()
    assert not p.decide("octo/secret", "standing").allowed


def test_critical_repo_needs_an_exact_entry():
    p = _bound()
    assert not p.decide("octo/openspec", "standing").allowed       # installed, critical, no entry
    assert "critical" in p.decide("octo/openspec", "standing").reason
    assert p.decide("octo/ta-policy", "standing").allowed  # exact entry
    assert not p.decide("octo/core-x", "standing").allowed         # a glob in `critical` is honoured too


def test_a_wildcard_entry_does_not_reach_a_critical_repo():
    p = _bound("""
read: {standing: {allow: ["octo/*"]}, adhoc: {allow: ["octo/*"]}}
critical: ["octo/openspec"]
""")
    assert p.decide("octo/app", "standing").allowed
    assert not p.decide("octo/openspec", "standing").allowed
    assert not p.decide("octo/openspec", "read").allowed and not p.adhoc_permitted("octo/openspec")


def test_push_eligibility_order():
    p = Policy.load("""
critical: ["octo/crit"]
read: {standing: {deny: ["octo/secret"]}}
write: {deny: ["octo/nowrite"], push: {allow: ["octo/a", "octo/b", "octo/c", "octo/d", "octo/e", "octo/frozen", "octo/nopush", "octo/nowrite", "octo/crit", "octo/secret", "octo/zzz", "octo/x", "octo/ok", "octo/app"], deny: ["octo/nopush"]}}
""")
    assert p.push_eligible("octo/x").allowed
    for repo, word in (("octo/nopush", "denied"), ("octo/nowrite", "denied"), ("octo/secret", "denied"),
                       ("octo/crit", "critical"), ("other/x", "no write.push.allow")):
        d = p.push_eligible(repo)
        assert not d.allowed and word in d.reason
    assert not Policy().push_eligible("octo/x").allowed  # off unless policy lists repos


def test_push_floor_is_not_policy_relaxable():
    for ns in ("**", "*", "ta", "ta/*", "/ta/**", "ta/**/x", ""):
        with pytest.raises(ValueError, match="floor"):
            Policy.load(f"write: {{push: {{profile: {{namespace: '{ns}'}}}}}}")
    assert Policy.load("write: {push: {profile: {namespace: 'agent/**'}}}").write.push.profile.namespace == "agent/**"
    with pytest.raises(ValueError):
        Policy.load("write: {push: {profile: {bypass_apps: true}}}")  # unknown knobs are refused


def test_ci_acceptance_is_per_repo_or_profile_wide():
    p = Policy.load("write: {push: {accept_ci: ['octo/a*']}}")
    assert p.ci_accepted("octo/ab") and not p.ci_accepted("octo/b")
    assert Policy.load("write: {push: {profile: {ci: accepted}}}").ci_accepted("octo/b")


def test_notify_routes_pick_a_channel_by_project():
    p = Policy.load("notify: {routes: [{repos: ['octo/web*'], channel: web}, {repos: ['octo/*'], channel: other_team}]}")
    assert (p.notify_channel("octo/website"), p.notify_channel("Octo/api"), p.notify_channel("x/y")) == ("web", "other_team", "")
    for bad in ("Has Space", "#web", "", "a" * 70):
        with pytest.raises(ValueError):
            Policy.load(f"notify: {{routes: [{{repos: ['a/b'], channel: '{bad}'}}]}}")


def test_auto_install_is_no_longer_a_policy_key():
    with pytest.raises(ValueError):
        Policy.load("write: {push: {auto_install: false}}")


def test_apps_are_public_ids_in_the_policy():
    p = Policy.load("github_apps: {reader: {client_id: Iv1.r, slug: ta-reader}, pusher: {client_id: Iv1.p, slug: ta-pusher}}")
    assert (p.github_apps.reader.client_id, p.github_apps.pusher.slug) == ("Iv1.r", "ta-pusher")
    assert Policy.load("{}").github_apps.reader.client_id == ""  # unset: the deployment's value is the fallback


def test_an_app_secret_cannot_be_put_in_the_policy():
    with pytest.raises(ValueError):
        Policy.load("github_apps: {reader: {client_id: x, private_key: y}}")


def test_old_apps_key_is_accepted_with_a_warning_and_not_alongside_the_new():
    with pytest.warns(UserWarning, match="github_apps"):
        p = Policy.load("apps: {reader: {client_id: Iv1.r}}")
    assert p.github_apps.reader.client_id == "Iv1.r"
    with pytest.raises(ValueError):
        Policy.load("apps: {}\ngithub_apps: {}")


def test_decisions_carry_a_code_callers_branch_on():
    """T9/6.2: callers match `Decision.code`, never the reason text, so rewording a reason changes no behaviour."""
    from terracotta_general.policy import Code, Policy, Tier

    pol = Policy.load("""
read: {standing: {allow: ["o/*"], deny: ["o/secret"]}}
critical: [o/crit]
write: {push: {allow: [o/a], critical: [o/crit]}}
""")
    assert pol.push_eligible("o/a").code is Code.ALLOWED
    assert pol.push_eligible("o/b").code is Code.NOT_LISTED
    assert pol.push_eligible("o/secret").code is Code.DENIED
    assert pol.decide("o/crit", "standing").code is Code.CRITICAL_NEEDS_ENTRY
    assert pol.push_kind("o/crit") is Tier.CRITICAL and pol.push_kind("o/a") == "standard"
