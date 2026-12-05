# terracotta-general: the access broker

What it is, why it exists, what it defends against, and the lifecycles it runs. Written for someone
who will operate it, review it, or build on it. Setup steps are in [runbook.md](runbook.md); the
API is in [`contract/openapi.yaml`](../contract/openapi.yaml). This page is about the workspace
sandbox, its only caller today.

Last checked against the code: 2026-12-05. Things marked **planned** are specified but not built.

## 1. Purpose

`terracotta-general` (the broker) is the single place the workspace sandbox gets GitHub access from.
The sandbox is a pod where an AI coding agent runs arbitrary code, so it is assumed to be prompt-injected
or running hostile code. The broker lets that agent do useful work (clone, read, and, with a human's
say-so, push) while guaranteeing that the sandbox never holds:

- a GitHub App private key,
- a standing write credential,
- any way to approve, start or extend its own access.

It is an access manager, not only a token minter. It owns four things: **policy** (which repos at
which level, for how long), the **human approval** step, the **grants in flight**, and the
**audit trail**.

## 2. Motivation

| Without a broker | Consequence |
|---|---|
| A PAT or SSH key in the sandbox | One injected prompt exfiltrates a credential that works from anywhere, until someone notices. |
| ssh-agent forwarding | The agent can sign anything while the session is open; the approval is the whole session, not an action. |
| One GitHub App with write and a key in the pod | A leaked key mints write tokens unattended. |

The design keeps the only standing secret read-only, makes every write a fresh human decision for one
repository and a short time, and puts the decision outside the sandbox: the broker runs in its own pod,
the operator reaches it over SSH, and the sandbox can only ask.

## 3. Components

```
 sandbox pod (untrusted)                    broker pod (trusted)                      GitHub
 ┌──────────────────────┐   HTTP 8080      ┌───────────────────────────┐
 │ git ──► credential   │ ───────────────► │ serve (daemon)            │ ──► reader App: 1 h read tokens
 │        helper        │  SA token        │  sandbox API  (TCP)       │ ──► writer App: device flow,
 │ ws tool              │  (TokenReview)   │  admin API    (unix sock) │     scoped write token
 └──────────────────────┘                  │  timers, audit, policy    │
                                           ├───────────────────────────┤
 operator (phone/desktop) ── SSH 2222 ───► │ sshd: forced command only │
                                           └───────────────────────────┘
                                              ▲ policy file mounted from the policy repo
```

- **Daemon (`serve`)**: one asyncio process. Two listeners: the *sandbox API* on TCP and the *admin API* on
  a unix socket that only the sshd container can reach. Timers refresh standing tokens, revoke grants at
  their end, poll the policy file, and refresh operator keys.
- **Operator CLI**: the same executable. Over SSH, a forced command runs only the allowlisted subcommands
  (`status`, `grant`, `revoke`, `check`, `setup`, `log`, `stop`, `resume`, `policy show`, `keys refresh`).
- **Credential helper** (in the sandbox): `git` calls it for every request; it asks the broker, holds
  nothing, caches nothing, and prints the broker's hint on a denial.
- **Two GitHub Apps** (blast radius): `reader` (contents and metadata read; its private key is in the
  broker) and `writer` (contents write and pull requests; no key anywhere, only a client secret in the
  broker; write exists only as a device-flow user token a human approves).
- **Policy repo** (`ta-policy`): the reviewed source of what is allowed. The broker applies a valid file
  as soon as it changes; a merge to the protected `main` is the approval.

## 4. Access levels

| Level | Who authorizes | Lifetime | Token |
|---|---|---|---|
| Public repos | nobody | n/a | none, anonymous clone |
| **Standing read** | the policy (git-reviewed allowlist) | permanent while allowed | 1 h installation token narrowed to the allowed repos, refreshed before expiry |
| **Ad hoc read** (`grant read`) | the operator's SSH login | policy cap (e.g. 4 h) | narrowed to one repo, re-minted while the grant lives |
| **Write** (`grant write`) | the operator's own GitHub login on the phone (device flow) | policy cap (e.g. 2 h) | scoped to one repo and minimal permissions; revoked at TTL |

Rules that hold at every level: policy `deny` always wins; tokens are verified against the request and
revoked unserved if broader; a repo outside policy is simply not served.

## 5. Threat model

### What is trusted

| Component | Trust |
|---|---|
| Workspace sandbox | **Untrusted.** Assume prompt-injected or malicious code runs there. |
| Broker | Trusted. Holds the reader App key and the writer client secret. |
| Operator SSH keys and phone | Trusted for approval. A stolen unlocked phone is out of scope. |
| GitHub | Trusted as identity and authorization provider. |
| Policy repo `main` | Trusted: merging there changes live authority. |
| LLM API | Receives workspace content by design. |

Out of scope: a compromised cluster admin or node, a compromised GitHub.

### Adversaries

- **A1** the prompt-injected agent in the sandbox (the likely one).
- **A2** malicious dependencies or build scripts the agent runs.
- **A3** a network peer inside the cluster or VPN.
- **A4** a phisher showing the operator a fake approval link.

### Invariants

| # | Invariant | How it is enforced |
|---|---|---|
| I1 | No App key, client secret or standing write token exists in the sandbox. | Secrets mounted only in the broker pod; integration tests scan the sandbox disk and environment. |
| I2 | The sandbox cannot start, approve or extend a grant. | Admin routes exist only on the unix socket; the sandbox API has no such route; the broker's SSH port is not reachable from the sandbox. |
| I3 | Write needs a fresh human approval per grant; grants are single-repo, time-boxed and revoked at TTL. | Request records: approved once, 5-minute approval window, scoped token, revoke at end. |
| I4 | Sandbox read is exactly the policy allowlist plus active ad hoc grants. | Narrowed installation tokens; policy decision before every mint. |
| I5 | Every token GitHub returns is checked against the request and revoked if broader. | Response verification after each mint. |
| I6 | Egress is default-deny with an allowlist; no private ranges, other namespaces or API server. | Network policy (deployment) and the egress policy repo. |
| I8 | Policy from the policy repo applies automatically; an invalid file is rejected and the last good one kept; grants the new policy forbids are revoked. | `Lifecycle.reload` / `apply_policy`; unit tests. |
| I9 | Secrets never appear in logs. | Audit field allowlist, type checks, credential-shaped values refused. |
| I10 | A restart leaves no extra access. | Grants and parent tokens are memory-only; the one live token kept on disk is a scoped write token in a 0600 file, revoked at startup before serving. |

### Accepted and residual risks

- **R1 Reader exposure.** The agent can read every allowlisted private repo and leak it through any allowed
  egress (the LLM API at minimum). The control is a narrow allowlist.
- **R2 Approval proves presence, not content.** Device-flow approval shows a human logged in, not which repo
  or TTL; those come from the command typed over SSH, which prints them first. A prompt-injected agent with GitHub
  egress could start its own device flow for the writer App and ask the operator to approve that code. Approve only
  a code the broker printed on your own SSH session, and check the page names the writer App.
- **R3 No branch scoping.** A write token can push any branch of its repo. Each writable repo needs
  branch protection on its default branch; repos that cannot have it (private, free plan) stay read-only.
- **R4 Broker compromise** exposes the reader key (read all installed repos) and the writer client secret
  (revoke or narrow tokens, not mint). Separate namespace, minimal RBAC, network policy, non-root, sealed secrets.
- **R5 Restart gap.** A scoped write token lives 8 h at GitHub whatever the grant TTL, so it is revoked, not left to
  expire; if GitHub is unreachable at that moment it stays live until a revoke succeeds or 8 h pass.
- **R6 Operator key compromise.** Starts a grant and gets ad hoc read (capped by policy); write still needs the
  GitHub approval. Operator keys come from the operator's GitHub account, which already gates write.
- **R7 LLM egress is a data path** and is always allowed.
- **R16 Live policy.** A compromised merge to the policy repo changes authority at once. The control is that
  repo's hardening: protected `main`, signed commits, permission diff, a human-gated environment for widening egress,
  and a daily sweep.

Full register, including the other services, is in the project's threat-model spec.

## 6. Lifecycles

### 6.1 A grant request

```
        grant read/write (SSH)                 5 min unapproved
 (none) ────────────────────► PENDING ───────────────────────────► REVOKED
                                │ approve (read: at once; write: phone)
                                ▼
                            APPROVED ── ttl elapses ──► EXPIRED
                                │ revoke / stop / policy forbids
                                ▼
                             REVOKED
```

A request is approved at most once. An approved, unexpired request may be served repeatedly (git calls the
helper per operation) and never extends. The token is revoked at the end, not left to GitHub's expiry.

### 6.2 Standing read

1. At start and on each refresh, the broker lists every installation's repos with a metadata-only token (revoked
   immediately) and keeps those that match `read.standing`.
2. It mints narrowed 1 h read tokens (up to 500 repos each) and refreshes them 10 minutes before expiry;
   superseded tokens are revoked at once.
3. On a policy change the allowlist is resolved again. If GitHub is unreachable, current tokens keep serving until
   they expire and new ones fail loudly.

### 6.3 Ad hoc read

`grant read owner/repo [ttl]` over SSH. Authorized by the key, capped by `read.adhoc.max_ttl`, refused if the repo
is already on the standing list or denied. The grant outlives its 1 h token: the broker re-mints a few minutes
before expiry and revokes the old one.

### 6.4 Write

1. Operator runs `grant write owner/repo [ttl]` over SSH; the CLI prints the repo and TTL, then GitHub's
   verification URL and code.
2. The operator opens the URL on their phone, signs in (2FA or passkey) and enters the code. Window: 5 minutes.
3. The broker gets a parent user token, uses it once to mint a **scoped** token (one repo, minimal permissions),
   verifies the response, then revokes the parent. The refresh token is never stored or logged.
4. The sandbox's `git push` is rewritten to the `writer` identity; the helper serves the scoped token only to
   that identity, only while the grant is approved.
5. At the TTL, on `revoke`, on `stop`, or at startup, the token is revoked (retried with backoff, write-ahead
   audited). A scoped token cannot be shortened below its 8 h, so revoke is the only way it ends early.

CLI exit codes: approved 0, denied 3, expired 4.

### 6.5 Policy

```
 author PR ──► policy CI (lint, schema, permission diff) ──► human merge (signed) ──► Flux mounts file
                                                                                         │ poll ~30 s
   invalid file: last good keeps serving, audit + status banner  ◄── parse + validate ◄──┘
   valid change: swap in memory, revoke grants it forbids, refresh standing, save to state, audit old→new hash
```

There is no `policy approve`: review happens in the policy repo. `policy show` is read-only. The last applied
policy text and the stop flag are kept in a small state file so a restart (or an invalid new file) falls back to it.
A broker with no state and no valid file denies everything. `terracotta-general policy check FILE` validates a file
offline with the same loader; the policy repo's CI runs it before a merge is possible.

### 6.6 Emergency stop

`stop` sets a persisted flag first (so an outage cannot leave serving open), then revokes every token, drops
standing tokens, and suspends the Apps' installations (suspension also kills tokens issued earlier). It reports
`INCOMPLETE` if anything failed and is safe to repeat. The flag survives restarts. `resume` lifts it and
unsuspends; it stays stopped if an unsuspend fails. Needs only the SSH key; write still needs a fresh approval.

### 6.7 Restart and crash

Grants and parent tokens are memory-only: a restart drops all grants and the sandbox falls back to standing
read after the first refresh. Live write tokens are listed in a 0600 file on the broker's volume and revoked
before the broker serves anything. The audit log continues its hash chain from the previous run.

### 6.8 Operator keys

SSH keys for the operator come from the GitHub accounts named in the deployment (refreshed at start and every
6 hours, or `keys refresh`), plus an optional static file. They are a deployment setting, not policy, so the
first login does not depend on policy having loaded. A failed or empty refresh keeps the previous keys.

### 6.9 Audit

One JSON line per request, grant, mint, serve, refusal, revoke and policy event, to stdout (and optionally a file).
Each line carries the hash of the previous one; `log --verify` checks the chain and the daemon refuses to start on
a broken chain read from the previous run's file. Field names are an allowlist, values must be strings or
integers, credential-shaped values are refused. A truncated tail is not detectable from the chain alone: ship
stdout to durable storage and note the record count and last hash that `status` prints.

## 7. The workspace side

The sandbox image (`workspace/`) is built to be useless to an attacker who owns it, and useful to the agent:

- **Runs unprivileged**: non-root `agent`, no sudo, no setuid, sshd on a high port, pubkey only, local forwarding only.
- **`git-credential-terracotta`**: for `github.com` it sends the pod's projected ServiceAccount token (audience
  bound to the broker, checked with TokenReview) and the contract version. A denial is relayed as a line starting
  `terracotta:` that names the exact operator command (for example `terracotta-general grant write owner/repo`).
- **System git config**: reads use the helper; `pushInsteadOf` sends pushes to the `writer` identity so write is
  served or refused by the broker, never by a stored token. Commits get an `Agent-authored:` trailer from a hook.
- **`ws`**: `ws clone`, `ws status`, and `ws egress request HOST --reason ...`, which opens a pull request on the
  policy repo (it needs a write grant, so it prints the command the operator must run). The agent cannot merge it.
- **Egress**: outbound is limited by an allowlist kept in the policy repo; other hosts time out.
- **Rules file** (`AGENTS.md`): tell the agent never to look for credentials, to relay `terracotta:` lines word for
  word and stop, and never to bypass the hooks. These are guidance, not a boundary: the boundary is that the
  credentials are not there.
- **Supervisor**: `tini` runs a small supervisor that restarts sshd (the pod fails if it keeps dying), refuses
  to start with no authorized keys, and renders the SSH session environment explicitly.

What the agent can still do, by design: read every allowlisted repo, read raw tokens the helper returns (a
token is only as good as its scope and TTL), and send any of it over allowed egress. That is why the allowlist
and the egress list are the controls that matter most.

## 8. Not yet built, and known gaps

Verified in an independent review on 2026-12-05 and tracked in the `ta-general-hardening` change:

- Read and standing tokens are not reliably revoked when a revoke call fails, and not at all after a crash.
- Serving does not re-check policy, and a policy apply that fails partway is not retried.
- A pending write request is not re-checked against policy when the device code is approved.
- A syntax error or duplicate key in the policy file is not reported as invalid; an invalid file keeps the
  previous (possibly more permissive) policy.
- The sandbox API audits every unauthenticated refusal with no budget, and the audit file shares a volume with
  state.
- The sandbox-to-broker hop is plain HTTP inside the cluster, protected only by a network policy and the
  audience-bound token.
- The admin socket is world-writable inside the pod and the sshd container shares the broker's uid and volumes.

Also open: sourcing a read-only mirror of the audit stream into a database for querying (the file stays the
source of truth), and real GitHub and cluster verification of the full flow (the Compose harness stubs both).
