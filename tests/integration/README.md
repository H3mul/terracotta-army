# Container-level integration harness

Docker Compose, no Kubernetes: the real `terracotta-general` image (daemon and operator sshd), a
sandbox-side curl client, and a stub that serves the GitHub App API (`general/tests/fake_github.py`)
and Kubernetes TokenReview. Scenarios drive the operator over real SSH, as from the phone.

    uv run --project general pytest tests/integration -v     # needs docker; ~70s

Covers: real git clone and fetch through the workspace credential helper against a TLS stub of github.com, push refusal with the broker hint, no token on the workspace disk; approval gate, standing and ad hoc read, hints, identity and contract checks, revoke at
"GitHub", branch-protection report, forced-command SSH, no admin surface for the sandbox,
emergency stop and its persistence across a broker restart, audit chain; the push tier end to end (onboarding with the operator's `gh` token over SSH, push through the helper, one-repo token, PR announcement, stop and resume) and the hand-push refusal for repos that are not repo-onboarded.

Not covered (by design, see ta-deployment): RBAC, NetworkPolicy, real TokenReview, runtime class.
