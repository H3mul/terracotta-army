# terracotta-general: the access broker and the git gate

What it is, why it exists, what it defends against, and the lifecycles it runs. Written for someone
who will operate it, review it, or build on it. Setup steps are in [runbook.md](runbook.md); the
API is in [`contract/openapi.yaml`](../contract/openapi.yaml). This page is about the workspace
sandbox, its only caller today.

Last checked against the code: 2026-12-09 (ta-policy-tree Run R: policy is `GitBroker` and `GitRepo` documents, membership is explicit, the git gate is the only write route). Things marked **planned** are specified but not built. The policy keys are not listed here: the generated reference (`docs/policy/` in `ta-policy`, built from the models' descriptions) is the key reference, and `tests/hygiene/test_docs_keys.py` checks that every key path written in these docs exists.

## Words

"Onboard" is never used alone. **Repo onboarding** makes a repo pushable by agents: a `GitRepo` document with push enabled in `ta-policy`, and the Pusher App installed on the repo (the user's step, `scripts/repo-onboard.sh`). **App onboarding** is forking, packaging, deploying and registering an application (`ta-app-onboarding`). **Capability onboarding** is the checklist that turns a new workflow proposal into a merged policy PR (`ta-capability-onboarding`). A **member** is a repo that has a `GitRepo` document; every other repo is denied.

## 1. Purpose

`terracotta-general` (the broker) is the single place the workspace sandbox gets GitHub access from, and its
second entrypoint, `terracotta-general gate`, is the only place a push can come from. The sandbox is a pod where
an AI coding agent runs arbitrary code, so it is assumed to be prompt-injected or running hostile code. The broker
lets that agent do useful work (clone, read, and push branches under a policy) while guaranteeing that the sandbox never holds:

- a GitHub App private key,
- any write credential (pushes go to the gate, which holds the only one),
- any way to change policy or extend its own access.

It owns **policy** (which repos are members and what each may do), **read tokens**, and the **audit trail**; the
gate enforces the push policy and keeps its own audit chain.

## 2. Motivation

| Without a broker | Consequence |
|---|---|
| A PAT or SSH key in the sandbox | One injected prompt exfiltrates a credential that works from anywhere, until someone notices. |
| ssh-agent forwarding | The agent can sign anything while the session is open; the approval is the whole session, not an action. |
| One GitHub App with write and a key in the pod | A leaked key mints write tokens unattended. |

The design keeps the only credential the sandbox can reach read-only and one repository wide (minted when git
asks), moves every write behind a gate that validates each push against the policy and builds the push itself,
and puts both outside the sandbox: they run in their own pods, the operator reaches the broker over SSH, and the
sandbox can only ask.

## 3. Components

```
 sandbox pod (untrusted)                  broker pod (trusted)                    GitHub
 ┌──────────────────────┐  HTTP 8080      ┌───────────────────────────┐
 │ git ──► credential   │ ──────────────► │ serve (daemon)            │ ──► reader App: one-repo read tokens
 │        helper        │  SA token       │  sandbox API  (TCP)       │
 │ ws tool              │  (TokenReview)  │  admin API    (unix sock) │
 │ git push ──────────┐ │                 │  timers, audit, policy    │
 └────────────────────┼─┘                 ├───────────────────────────┤
                      │ HTTP 8081         │ sshd: forced command only │ ◄── operator (SSH 2222)
                      ▼                   └───────────────────────────┘
        git gate (own Deployment) ──► pusher App: 60 s one-repo push token, minted after validation
                      ▲ both read the policy tree: ta-policy releases (or a mounted directory)
```

- **Daemon (`serve`)**: one asyncio process. Two listeners: the *sandbox API* on TCP and the *admin API* on
  a unix socket that only the sshd container can reach. Timers follow the policy source, revoke read tokens at
  their end, and refresh operator keys.
- **Operator CLI**: the same executable. Over SSH, a forced command runs only the allowlisted subcommands
  (`status`, `check`, `revoke`, `log`, `setup`, `policy show`, `keys refresh`, `stop`, `resume`, `repo-onboard list|check`).
- **Credential helper** (in the sandbox): `git` calls it for every request; it asks the broker, holds
  nothing, caches nothing, and prints the broker's hint on a denial.
- **Git gate** (`gate`): its own Deployment, the same image. It mounts only the Pusher key and reads the same policy.
- **Two GitHub Apps** (blast radius): `reader` (contents and metadata read, plus checks, Actions and statuses read when a repo's
  `grants.push.ci_read` is on) and `pusher` (contents and pull requests write; never administration or workflows). Both keys are in the
  broker (the Pusher reads pull requests for notices); the gate holds the Pusher key. There is no approval-based write App.
- **Policy repo** (`ta-policy`): the reviewed source of what is allowed, as a tree of `GitBroker` and `GitRepo` documents. A merge to its
  `main` publishes a versioned release, which is what the broker and gate follow. `GitBroker` is the git family's root (`policy/brokers/`, at most one
  document); with none, the git broker and gate deny every request, whatever documents members have.

## 4. Access levels

| Level | Who authorizes | Lifetime | Credential |
|---|---|---|---|
| Public repos | nobody | n/a | none, anonymous clone |
| **Read** (members with `grants.read.enabled`) | the policy | `grants.read.ttl` per token | one-repo Reader installation token, minted when git asks and cached per repo for the ttl |
| **Push** (members with `grants.push.enabled`) | the policy, then the gate's checks on every push; no per-push approval | one push | none in the sandbox; the gate mints a 60-second one-repo Pusher token after validation |

Rules that hold at every level: a repo with no `GitRepo` document is denied; tokens are verified against the request and
revoked unserved if broader. A repo that is not a member is simply not served: a public one is read anonymously, a private one fails.

## 5. Threat model

### What is trusted

| Component | Trust |
|---|---|
| Workspace sandbox | **Untrusted.** Assume prompt-injected or malicious code runs there. |
| Broker and gate | Trusted. The broker holds the reader and Pusher App keys; the gate holds the Pusher key. |
| Operator SSH keys and phone | Trusted. A stolen unlocked phone is out of scope. |
| GitHub | Trusted as identity and authorization provider. |
| Policy repo `main` | Trusted: merging there changes live authority. |
| LLM API | Receives workspace content by design. |

Out of scope: a compromised cluster admin or node, a compromised GitHub.

### Adversaries

- **A1** the prompt-injected agent in the sandbox (the likely one).
- **A2** malicious dependencies or build scripts the agent runs.
- **A3** a network peer inside the cluster or VPN.

### Invariants

| # | Invariant | How it is enforced |
|---|---|---|
| I1 | No App key, client secret or write token exists in the sandbox. | Secrets mounted only in the broker and gate pods; integration tests scan the sandbox disk and environment. |
| I2 | The sandbox cannot change policy or extend its access: no approval and no grant exists. It may ask for a read credential and announce a PR. | Admin routes exist only on the unix socket; the sandbox API has no approve, grant or onboard route; the broker's SSH port is not reachable from the sandbox. |
| I3 | A write reaches GitHub only through the gate, for a member with push enabled, as a refspec the gate built from validated refs. | `gate/validator.py` rules, the per-commit path check, compare-and-swap on the value the client saw; the policy-coverage lint requires a test for every rule. |
| I4 | Sandbox read is exactly the members with `grants.read.enabled`. | Narrowed one-repo installation tokens; the policy decision comes before every mint. |
| I5 | Every token GitHub returns is checked against the request and revoked if broader. | Response verification after each mint. |
| I6 | Network scope is owned by Flux, static: no private ranges, other namespaces, node metadata or API server. | Cilium policies in the Flux repo (deployment). |
| I8 | Policy applies automatically; an invalid release or tree is rejected and the last good one kept; read tokens the new policy forbids are revoked and not served meanwhile. | `Lifecycle.reload`, `PolicySource`, serve-time checks; unit tests. |
| I9 | Secrets never appear in logs or annotations. | Audit field allowlist, type checks, credential-shaped values refused (also in `metadata.annotations`). |
| I10 | A restart leaves no extra access. | Read tokens are listed in a 0600 ledger until GitHub confirms the revoke, and revoked at startup. |

### Accepted and residual risks

- **R1 Reader exposure.** The agent can read every member repo that is private and leak it through any allowed
  public hosts (the LLM API at minimum). The control is a narrow member set.
- **R2 (retired).** There is no approval to phish or spoof. The remaining human acts are the policy PR merge and onboarding with the operator's own `gh` token.
- **R3 The gate is the only barrier.** GitHub cannot limit a token to a branch, so the gate's validator is the control. A validator bug or a
  leaked Pusher key writes wherever the Pusher is installed. GitHub-side protection (rulesets, branch protection, required reviews, Actions
  settings) is the repo owner's choice and the broker never reads it. A `ta/**` push also fires the repo's workflows with its secrets: that
  exposure is the owner's to close.
- **R4 Broker compromise** exposes the reader key (read all installed repos) and the Pusher key (push wherever the Pusher is installed). Separate
  namespace, minimal RBAC, network policy, non-root, sealed secrets.
- **R5 Restart gap.** A read token lives up to 1 h at GitHub, so it is revoked at start from the ledger; if GitHub is unreachable at that moment it
  stays live until a revoke succeeds or it expires.
- **R6 Operator key compromise.** Can `stop`, `resume` and `revoke`, and read the audit log; cannot widen policy (no command does).
- **R7 LLM egress is a data path** and is always allowed.
- **R16 Live policy.** A compromised merge to the policy repo changes authority at once. The controls are that repo's own protection (the
  owner's) and the release checks (published by `github-actions[bot]`, commit on `main`, manifest hashes).

Full register, including the other services, is in the project's threat-model spec.

## 6. Lifecycles

### 6.1 A read request

```
 git ─► helper ─► POST /v1/credential {host, path}, SA token ─► TokenReview ─► membership and `read.enabled`
                                                                   │ denied: 403 with a hint (the helper relays it)
                                                                   ▼
                          cached one-repo token for this repo? ─ yes ─► serve it
                                          │ no
                                          ▼
                       mint one-repo read token ─► verify it is not broader ─► cache for `read.ttl` ─► serve it
```

There is no pool, no standing set and no grant: membership decides, per request. A token is served repeatedly while cached (git calls the
helper per operation), never past its own GitHub expiry, and revoked at the end of its ttl, by `revoke`, by `stop`, or when a policy
change forbids the repo. A request cannot ask for another ttl. If GitHub is unreachable, cached tokens keep serving until they expire and
new mints fail loudly. When `grants.push.ci_read` is on for a repo its read token also carries the checks, Actions and statuses read
permissions (`ws ci status` uses it).

### 6.2 Writes: the git gate

Every write goes through the gate (`terracotta-general gate`, `ta-git-gate`). A repo is served when a `GitRepo` document names it and its resolved
`grants.push.enabled` is true; nothing at GitHub is read to decide that, so public and private repos alike are served. The workspace holds **no** write
credential: `ws repo clone` sets `remote.origin.pushurl` to `http://terracotta-gate:8081/git/<owner>/<repo>`, fetches still go to GitHub with the read
token, and the workspace's identity token (through the credential helper) is its only credential at the gate.

A push is a normal `git push`. The gate checks the caller (TokenReview), the membership above and the push limits (`grants.push.limits`, counted in
memory, reset on restart), takes a per-repo lock, refreshes a disposable bare repo from GitHub (full history when the repo has `paths`, because the
per-commit check needs it; shallow otherwise), and runs `git receive-pack` on the client's pack in a subprocess that has no token (fsck on, size capped).
Its `pre-receive` hook only forwards the ref commands; the gate validates every command and builds **its own** refspec, never the client's:

- a ref is accepted only if it matches `grants.push.allowed_refs` and not `grants.push.denied_refs` (root defaults `ta/**` and `$default`); tags and non-branch refs are always refused;
- the live default branch is fast-forward only, never created or deleted by the gate, never given a merge commit, and can be opened only for a repo whose `grants.push.paths` is set;
- `grants.push.allow_force` and `grants.push.allow_delete` govern every other ref;
- with `grants.push.paths`, every commit the push adds is checked against it (renames count both sides, symlinks and submodule entries are refused, merge commits count what they add over every parent);
- one bad ref refuses the whole push.

The gate then mints a one-repo Pusher token (60 seconds), pushes with a compare-and-swap on the value the client saw (so a branch a human moved is never
overwritten), revokes the token, and answers; a refusal from the gate or from GitHub rejects the client's push with `remote: gate: ...` lines. Every ref
command is written to the gate's own hash-chained audit log (`gate-push`, `gate-refused` with the rule id, `gate-upstream-refused`, `gate-evict`, `gate-pr`), in
the broker's format. The cache is an LRU of bare repos under `TG_GATE_CACHE_MAX` (default 20 GiB, evicted to 90%, a repo over `TG_GATE_REPO_MAX` refused);
nothing in it is authoritative.

`ws pr open` opens the pull request through the gate (`POST /v1/pr`; the head must be a branch the gate pushed in the last 24 hours, the base is the default
branch) and then calls `POST /v1/notify {kind, repo, number}`: the broker reads the PR from GitHub and the controller posts the link to the repo's channel. What is
announced follows `notify.events` (`pr_open` the "ready for review" notice, `pr_merged` the outcome of a PR a CI merger handles, `pr_stalled` a watched PR with no
outcome). A `pr_open` notice is **held** until CI has had its say, so a PR the CI merger merges inside the window posts nothing: for a repo that notifies `pr_merged` the merger's `needs-human` or `failed` posts at once and the window's end posts "Waiting on CI"; any other repo posts "Ready for review" or "CI failed" from the head commit's check runs (needs `ci_read`; no runs at all releases it after one cycle) or "CI still running" at the window's end. The window is `notify.hold_minutes` (default 10 for a `pr_merged` repo, 30 otherwise); holds are kept in `notice-holds.json` beside the broker state, so a restart neither loses nor repeats one. Each notice is one line, `[repo #PR](url) title`, and one chat post: the controller edits it when the state changes (`needs-human`, a human merge), deletes it when the CI merger merges or the PR is closed, and attaches a message attachment so Mattermost shows no link-preview card (`TC_STATE_PATH` keeps the post ids across a controller restart). `ws pr status --wait` and `GET /v1/pr-status` report `pending`, `merged`, `needs-human`, `failed` or `closed`. There is no merge call. `ws ci` reads the
HEAD commit's check runs and statuses with the repo's read token (needs `grants.push.ci_read`), prints annotations and a bounded, sanitised log tail for failures.

**The gate is the only barrier** (R3): the policy-coverage check (`tests/hygiene/test_policy_coverage.py`) keeps every rule and every policy key covered by a test.

### 6.3 Policy

```
 author PR ──► policy CI (validate, schema, docs) ──► merge to main ──► release published by CI ──► broker and gate poll it
                                                                                                          │ ~60 s
   invalid or refused release: last good keeps serving, audit + status banner  ◄── verify + load ◄───────┘
   valid change: swap in memory, revoke read tokens it forbids, save to state, audit old→new version
```

There is no `policy approve`: review happens in the policy repo. `policy show` is read-only, and `policy validate DIR` checks a tree offline (and stamps the engine version it ran on in `.engine-validated` beside `DIR`; `policy pack` writes that as `min_engine` and refuses without it) with the same loader
that CI and the broker use. The broker follows `ta-policy`'s latest release (`TG_POLICY_SOURCE=release`, `TG_POLICY_REPO`, optional `TG_POLICY_PIN`), and the gate follows the broker (`TG_BROKER`; `GET /s/v1/policy` every minute, the last good policy kept on its volume, a cold gate with no broker refuses every push as "policy unavailable"): a release
counts only if `github-actions[bot]` published it, its manifest commit is on the remote's `main`, and the hashes and engine range check out. A mounted
directory (`TG_POLICY_PATH`, for Compose and development) is re-read when anything in it changes. A broker with no saved release and no valid tree denies everything.
Every audit record names the policy version that decided it.

### 6.3a Channels between the services (ta-release-v0-2-6 D5)

| From to | Transport | Auth | Carries |
|---|---|---|---|
| workspace to general | HTTP `:8080` | ServiceAccount token (TokenReview), contract header | `/v1/*`: git credential, `push-eligible`, `repo-policy`, `pr-status`, `notify`, `workspace-tools`, `status` |
| workspace to gate | HTTP `:8081` | same token | git smart-HTTP and `POST /v1/pr` |
| controller to general | HTTP `:8080`, polled | controller's token | `/c/v1/pending` (approvals and notices), `/c/v1/push-eligible` |
| gate to general | HTTP `:8080` | gate's token | `/s/v1/policy` (the applied release), `POST /s/v1/report` (push counters, shown as the remaining budget in `repo-policy`) |
| operator to general | unix `admin.sock`, HTTP, mode 0660, group `tgadmin` | filesystem permission | `/admin/*` |
| git `pre-receive` to gate | per-push unix socket in a temp directory | directory and file mode | ref commands and the quarantine location |
| operator or agent to workspace | sshd `:2222` | GitHub-fetched keys | sessions (agent forwarding is opt-in) |

General does not call the gate, and the controller calls neither the gate nor the workspace. The gate trusts the broker for the policy (it still checks the manifest and checksums); a compromised broker could therefore change what the gate allows. Rules: two services stay two processes (key separation); no new bespoke socket protocol: an operator channel is HTTP over a unix socket like `admin.sock`; sockets only where failing closed matters. There is no manual budget reset: restarting the gate pod clears the counters and the record of which branches the gate pushed.

### 6.4 Emergency stop

`stop` sets a persisted flag first (so an outage cannot leave serving open), then revokes every read token and suspends the Apps'
installations (suspension also kills tokens issued earlier, and the gate stops with the Pusher). It reports `INCOMPLETE` if anything failed and is
safe to repeat. The flag survives restarts. `resume` lifts it and unsuspends; it stays stopped if an unsuspend fails. Needs only the SSH key.

### 6.5 Restart and crash

Read tokens are listed in a 0600 ledger on the broker's volume and revoked at start, before anything is served; the sandbox's next request mints a new
one. The audit log continues its hash chain from the previous run, after cutting any half-written final line.

### 6.6 Operator keys

SSH keys for the operator come from the GitHub accounts named in the deployment (refreshed at start and every
6 hours, or `keys refresh`), plus an optional static file. They are a deployment setting, not policy, so the
first login does not depend on policy having loaded. A failed or empty refresh keeps the previous keys.

### 6.7 Audit

One JSON line per request, mint, serve, refusal, revoke and policy event, to stdout (and optionally a file).
Each line carries the hash of the previous one; `log --verify` checks the chain and the daemon refuses to start on
a broken chain read from the previous run's file. Field names are an allowlist, values must be strings or
integers, credential-shaped values are refused. A truncated tail is not detectable from the chain alone: ship
stdout to durable storage and note the record count and last hash that `status` prints.

## 7. The workspace side

The sandbox image (`workspace/`) is built to be useless to an attacker who owns it, and useful to the agent:

- **Runs unprivileged**: non-root `agent`, no sudo, no setuid, sshd on a high port, pubkey only, local forwarding only.
- **`git-credential-terracotta`**: for `github.com` it sends the pod's projected ServiceAccount token (audience
  bound to the broker, checked with TokenReview) and the contract version and gets a read token; for the gate it sends the pod token only. A denial is
  relayed as a line starting `terracotta:` that says why.
- **System git config**: reads use the helper; pushes go to the gate through `remote.origin.pushurl` (`ws repo remote refresh`). There is no write
  credential and no `writer` identity. Commits get an `Agent-authored:` trailer from a hook.
- **`ws`**: `ws <resource> <verb>` for `repo`, `openspec`, `pr`, `ci`, `home`, `keys`, `tool`, plus `ws status`; the full reference is [ws.md](ws.md). The old spellings (`ws clone`, `ws store ...`, `ws pr`, `ws ci`, `ws remote refresh`) still work for one release and warn.
- **Network**: public hosts are reachable; private ranges and the cluster are not (Flux Cilium policies; TA has no egress policy).
- **Rules file** (`AGENTS.md`): tell the agent never to look for credentials, to relay `terracotta:` lines word for
  word and stop, and never to bypass the hooks. These are guidance, not a boundary: the boundary is that the
  credentials are not there.
- **Supervisor**: `tini` runs a small supervisor that restarts sshd (the pod fails if it keeps dying), refuses
  to start with no authorized keys, and renders the SSH session environment explicitly.

What the agent can still do, by design: read every member repo, read raw tokens the helper returns (a
token is only as good as its scope and TTL), and send any of it to public hosts. That is why the member set
is the control that matters most.

## 8. Hardening state and known gaps

An independent review on 2026-12-05 produced the `ta-general-hardening` change. Built since:

- A token is forgotten only after GitHub confirms its revoke; failures are retried with backoff. Read tokens sit in a 0600 ledger beside the
  state file, and anything a crashed or restarted broker left behind is revoked before it serves anything.
- The credential response never claims an expiry later than the token's end.
- Serving re-checks policy: a repo the policy no longer makes a member is not served even if the revoke failed. A policy change stays
  "pending" and is retried every poll until every forbidden token is revoked.
- Policy loading rejects YAML syntax errors, duplicate keys, unknown keys and kinds, a `GitRepo` outside `repos/` or a broker document outside `brokers/`, a second `GitBroker` (`broker-once`), a duplicate `metadata.name` or remote,
  stray files and symlinks. An invalid tree or release still keeps the previous policy, so the policy repo's CI (`policy validate`) is what stops a typo
  from merging.
- Unauthenticated refusals are audited within a per-minute budget (the rest are counted in one summary line),
  invalid tokens are remembered for 10 s, a failed audit write does not advance the chain, and a half-written
  final audit line is cut off at start. `stop` runs every step even after a failure and reports each; `resume` lifts
  only the suspensions `stop` made.
- The sandbox gets a generic hint on a denial; the reason stays in the audit log and in `check`.
- The admin socket is 0660, group `tgadmin`; sshd runs as its own uid and mounts only the socket and the shared
  directory.

Still open, by decision:

- The sandbox-to-broker hop is plain HTTP inside the cluster, protected by a network policy (workspace pod only)
  and the audience-bound token; TLS or a mesh is the upgrade path.
- No `SO_PEERCRED` check on the admin socket; mode and group are the control.
- `log --file PATH` over SSH reads any path the operator names; `ssh-rsa` keys of any size are accepted (trust is
  the GitHub account); the workspace sshd key files live in `/tmp`.
- Audit mirroring into a database for querying (the file stays the source of truth), and real GitHub and cluster
  verification of the whole flow (the Compose harness stubs both).
- A controller-facing API and approval through chat are specified in `ta-general-controller-api`, not built.

## Writing to a repo

A public clone is free. To let agents push, add a `GitRepo` document with push enabled (`scripts/repo-onboard.sh OWNER/REPO` writes it and opens the policy PR)
and install the Pusher App on the repo. Push the allowed branches (by default `ta/**`); the gate does the rest. Pull requests to an upstream you do not
own are the user's to open.
