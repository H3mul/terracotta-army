# Operator runbook

What you do by hand, in order.

## 1. Create the reader GitHub App

On the GitHub account or organisation that owns the repositories:

1. Settings, Developer settings, GitHub Apps, New GitHub App.
2. Name it, set any homepage, untick Webhook (Active).
3. Repository permissions: **Contents: Read-only**. **Metadata: Read-only** is added automatically. Optionally **Checks**, **Actions** and **Statuses: Read-only** so the agent can see CI on its pull requests (used only for repos whose `grants.push.ci_read` is on; add them to the App first, and each installation owner must accept the change, or every token mint fails). Nothing else.
4. Where can it be installed: only on this account.
5. Create, then note the **Client ID** (starts with `Iv`).
6. Generate a **private key** (PEM). It is the only secret the broker holds. Treat it as read access to every repository the App can see.
7. Install the App on the account and choose the repositories it may ever see (the policy narrows further, to the repos that have a `GitRepo` document, but the App's installation is the outer limit).
   "All repositories" also covers repositories and forks you create later (checked: narrowed tokens still come back as `selected`), but then a leaked key reads every private repository you own, and only the policy (membership) narrows it. "Only select repositories" keeps GitHub's own limit.

### No Admin App

There is no third App and no approval step. Every write goes through the git gate, which holds the Pusher key (below); the sandbox holds no write credential,
and there is no phone approval, no device flow and no App installed on all repositories. If you ran an earlier release, delete the old Admin App in GitHub
(Settings > Developer settings > GitHub Apps) after the broker release that drops it is running, and remove `TG_GITHUB_APP_ADMIN_*` from the broker's environment (ignored if left).

### The Pusher App (pushes through the gate)

A second App, whose **private key the gate holds** (the broker also holds it, to read pull requests for notices) and whose permissions stop short of administration:

1. Repository permissions **Contents: Read and write** and **Pull requests: Read and write** only. Never Administration, Workflows or Secrets; without Workflows GitHub also refuses any push that touches `.github/workflows/**`. Device flow off.
2. Generate a **private key** (PEM). It is a standing credential: the gate mints a 60-second, one-repo token from it after validating each push. No client secret is needed.
3. Install it only on the repositories the agent may push to. Give the broker and the gate its Client ID and key path (`TG_GITHUB_APP_PUSHER_*`); without them pushes are off.

(An older "writer" App can become the Pusher: keep its key, turn device flow off. The Admin and `WRITER_*` settings are gone.)

## 2. Write the policy

The policy is a tree in `ta-policy`: `policy/brokers/git.yaml` (one `GitBroker` document, the git family's root: the defaults; with none, everything is denied) and `policy/repos/*.yaml` (one `GitRepo` document per member; file names are free).
A merge to its protected `main` is the approval: CI publishes a release and the broker and gate apply it within about a minute (an invalid release is ignored, the last good
policy keeps serving). **A repo with no `GitRepo` document is denied.** Every key is documented in the generated reference (`docs/policy/` in `ta-policy`); the examples show the shape only.

```yaml
# policy/brokers/git.yaml
schema: 1
kind: GitBroker
metadata: {name: default}
grants:
  read: {enabled: true, ttl: 1h}        # members are readable; a read token lives this long
  push:
    enabled: true                       # members are pushable unless their own document says otherwise
    ci_read: false                      # true: the repo's read token also reads checks, Actions runs and statuses (log text can contain what CI printed)
    allowed_refs: [ta/**]
    denied_refs: [$default]
    allow_force: true
    allow_delete: true
    limits: {per_repo_per_day: 24, per_day: 100, max_concurrent: 4}   # rolling 24 h; per_day and max_concurrent are root-only
notify: {events: [pr_open, pr_stalled]}
```

```yaml
# policy/repos/openspec.yaml  (any file name; one file may hold several documents)
schema: 1
kind: GitRepo
metadata: {name: openspec}
repo: github.com/me/openspec           # the remote; the only key that is required beyond the header
grants:
  read: {ttl: 30m}                     # a key it sets replaces the GitBroker's; lists replace, they do not append
  push: {allowed_refs: [main], denied_refs: [], paths: [specs/]}   # writing `main` needs `paths`
notify: {events: [pr_merged, pr_stalled]}  # a repo whose PRs a CI merger handles: no "ready for review" notice
```

A bare document (`schema`, `kind`, `metadata`, `repo`) inherits every default. `labels` and `project` are metadata; `metadata.annotations` are free-form notes that nothing decides on.
`terracotta-general policy validate DIR` checks a tree offline (CI runs it before a merge is possible). Over a push limit the gate refuses and audits; counts reset on restart.
`log --verify` also lists mints or revokes that were started but never finished (a crash mid-call).

### Onboarding a repo (pushes through the gate)

A member the gate serves needs a `GitRepo` document with push enabled and the Pusher App installed on the repo. Run `scripts/repo-onboard.sh OWNER/REPO...` on your own computer
(needs your `ta-policy` checkout, `TA_POLICY=path`, and `gh auth login`). It wraps `ta-policy/tools/repo_onboard.py` (flags: `--help`): a dry run by default; `--apply` writes the `GitRepo`
document, validates the tree with the engine your checkout pins, and `--pr` opens the policy pull request. Merging it turns pushes on. It applies and checks **no GitHub rulesets**: protecting
a repo on GitHub (rulesets, branch protection, required reviews, Actions settings) is your call and the broker never reads it. Your `gh` token never leaves your machine and the broker has no onboarding writer (A14).

Install the Pusher App on the repo by hand, in GitHub (Settings > Applications > the App > Configure): no credential can do it, not the `gh` login and not the App's own token (`ta-v1-scope-reset` A16). Read-only commands over SSH:
`repo-onboard list` (every repo the Pusher App is installed on, and whether it is a member the gate serves) and `repo-onboard check OWNER/REPO...` (member? Pusher installed?).

**App setup feedback.** The broker compares the Reader's and the Pusher's real permissions (`GET /app`) and what each installation has accepted with what it will ask for, at start, hourly, and at once (once a minute at most) after a refused token mint. A mismatch shows as `APP SETUP:` lines in `status`, an `app-warning` audit record, and a chat notice, each saying what to change by hand and where: a missing permission (for example Checks, Actions or Commit statuses on the Reader when a repo's `grants.push.ci_read` is on), a permission the Pusher must never hold (Administration, Workflows, Secrets) or the Reader holding write, an installation owner who has not accepted new permissions, or a key GitHub rejects. The sandbox only ever sees the generic refusal.

With `grants.push.ci_read` on for a repo, the agent runs `ws ci status` to see its branch's checks and the log tail of failed ones, and fixes them on the same branch (exit codes: 0 passing, 1 failing, 3 running, 4 not readable). After a pull request, the agent runs `ws pr`; the broker reads that PR from GitHub (it must be open, same repo, an allowed branch) and the controller posts its link to the repo's `notify.channel`, or the default one, if `notify.events` has `pr_open`. Titles are posted as plain text only.

### The git gate (deployment)

1. Run it: the `terracotta-gate` HelmRelease (homelab repo) runs `terracotta-general gate` with the Pusher key and `TG_BROKER` (it takes its policy from the broker, which holds the one pin, and reports its push counters back; it needs a projected token with the broker's audience at `TG_BROKER_TOKEN_PATH`). A mounted `TG_POLICY_PATH` is for tests and a standalone gate.
   Settings: `TG_GIT_GATE_PORT` (8081), `TG_GATE_CACHE_DIR`, `TG_GATE_CACHE_MAX` (bytes, 20 GiB), `TG_GATE_REPO_MAX` (5 GiB), `TG_GATE_MAX_PUSH` (256 MiB), `TG_AUDIT_FILE`. The workspace needs `TG_GIT_GATE`, the gate base URL (default `http://terracotta-gate:8081`; the dotfiles `pushInsteadOf` rule and `ws` read it) and egress to it.
2. Existing checkouts: `ws repo remote refresh` points their pushes at the gate (new `ws repo clone`s do it themselves).
3. Check it: `check OWNER/REPO` over SSH shows membership; push a `ta/<topic>` branch from the workspace and open the PR with `ws pr open`; a push to the default branch must come back `remote: gate: push refused by rule denied-ref`.

Cache: nothing to back up. Eviction is automatic (`gate-evict` in the audit log); deleting the volume costs a re-fetch per repo. The gate's audit log is its own hash chain; read it like the broker's.

## 3. Run the broker

One image, two containers in one pod (or two services in Compose): the daemon and the operator sshd.

| Setting | Meaning |
|---|---|
| `TG_POLICY_SOURCE`, `TG_POLICY_REPO`, `TG_POLICY_PIN` (broker only; the gate follows the broker) | `TG_POLICY_SOURCE=release` makes the broker follow the latest release of the `owner/ta-policy` named by `TG_POLICY_REPO` (read through the Reader App, polled about every 60 s; a release counts only if `github-actions[bot]` published it from a commit on `main`); `TG_POLICY_PIN=<version>` freezes on a release |
| `TG_POLICY_PATH` | a mounted policy tree (a directory with `brokers/` and `repos/`), re-read when anything in it changes; for Compose and development, unused in release mode |
| `TG_SANDBOX_IDENTITY` | the one ServiceAccount allowed to call the sandbox API, `system:serviceaccount:<ns>:<name>` |
| `TG_GITHUB_APP_READER_CLIENT_ID`, `TG_GITHUB_APP_READER_KEY_PATH` | the Reader App's Client ID (required) and the path to its PEM. GitHub Apps are not policy: a tree with `github_apps` is refused |
| `TG_GITHUB_APP_PUSHER_CLIENT_ID`, `TG_GITHUB_APP_PUSHER_KEY_PATH` | the Pusher App's Client ID and the path to its PEM; with both, PR notices are on, else off (the gate has its own copy of these settings and requires them) |
| `TG_CONTROLLER_IDENTITY` | the one ServiceAccount (`system:serviceaccount:<ns>:<name>`) allowed to read `/c/v1/pending`; unset, that route refuses everyone |
| `TG_OPERATOR_GITHUB_USERS` | space or comma separated GitHub logins whose SSH keys (`github.com/<login>.keys`) become operator keys; refreshed at start and every 6 hours, keys from the static `authorized_keys` file still work. The first login is the **administrator** (shown by `status`) |
| `TG_STATE_PATH` | where the last applied policy version and stop flag persist (read tokens sit in `read-tokens.json` beside it); mount a small volume (default `/var/lib/terracotta/state.json`) |
| `TG_AUDIT_FILE` | optional audit file (the audit log always goes to stdout); set it on both containers, in the **shared** directory (`/var/lib/terracotta-shared`, read-write for the broker, read-only for sshd), so `log` works over SSH and a full audit disk cannot break the state or token files |
| `TG_ADMIN_SOCKET` | admin unix socket, shared with the sshd container (default `/run/terracotta/admin.sock`) |

On the homelab cluster (Flux repo `cluster/terracotta-army/`) the broker's GitHub secret is sealed straight from the files, so the plain secret never lands on disk:

```
kubectl create secret generic terracotta-general-github -n terracotta-army \
  --from-file=reader.pem=<reader key>.pem \
  --dry-run=client -o yaml | kubeseal --cert sealed-secrets.pem -o yaml \
  > cluster/terracotta-army/sealed-secret-terracotta-general-github.yaml
```

Then set the image tag and digest from the release notes, put your public keys in the authorized-keys ConfigMap, and set the HelmRelease's `suspend` to `false`.

Operator keys can come from your GitHub account instead of (or as well as) the static file: set `TG_OPERATOR_GITHUB_USERS`, and run `keys refresh` over SSH to pull them now. A refresh that fails or finds no keys keeps the previous ones. Anyone who can add a key to that account can then log in, so use a strong GitHub login. The workspace does the same for its own sshd with `WS_GITHUB_USERS` (`ws keys refresh`).

The sshd container needs your public key(s) at `/etc/terracotta/authorized_keys`, and a volume at `/var/lib/terracotta-ssh` so its host key persists. Run both containers read-only, as non-root, with no capabilities (the Compose harness does).

The workspace calls the broker with its projected ServiceAccount token (audience `terracotta-general`); the broker checks it with TokenReview, so its ServiceAccount needs only the `system:auth-delegator` role.

## 4. Log in

```
ssh -p 2222 tg@<broker-host>            # interactive prompt, easy on a phone
ssh -p 2222 tg@<broker-host> status     # or one command at a time
```

Only the operator commands exist there; anything else is refused.

## 5. First start

A broker with no valid policy and no saved state denies everything.

```
policy show                # the policy in force (version, when applied) and whether the latest tree or release is currently invalid
status                     # member count, live read tokens, what the Apps lack
check owner/repo           # why a repo is allowed or denied: member? read? push?
```

There is no approve step: review happens in the `ta-policy` PR.

## 6. Day to day

```
setup owner/repo            # checks the repo is a member, then prints the `ws repo clone` line for the sandbox
revoke owner/repo           # take its read token back now (the token is revoked at GitHub too; the next request mints another)
log --since 1h              # recent events (needs the audit file)
log --verify                # check the audit hash chain
```

**Reads and writes.** A member needs nothing from you: git asks for a read token and the gate serves pushes. A repo with no `GitRepo` document is refused with a hint and the agent tells you; add the document (see "Onboarding a repo"), or fetch the branch on your own machine and push it with your own credentials:

    git fetch ssh://agent@workspace/workspace/dev/<project> ta/<topic>:ta/<topic>   # then: git push origin ta/<topic>

Do not forward your ssh-agent or copy keys or a `gh` token into the pod (R37). Nothing is approved on a phone and the sandbox holds no write token.

When a workspace git command fails, its message begins `terracotta:` and says why. Show it to the agent's user; a new request asks again.

## 7. Emergency stop

```
stop      # revokes read tokens, suspends the Apps' installations (the gate stops too), blocks serving
resume    # lifts it; the next request mints a read token again
```

`stop` survives a restart. If it prints `INCOMPLETE`, serving is already blocked locally; run it again once GitHub is reachable.

## 8. Rotating keys

1. In the App settings generate a new private key.
2. Replace the secret the broker mounts and restart the broker (read tokens are revoked at start and minted again on request).
3. Delete the old key in the App settings.

## 9. Lost phone or leaked operator key

Your SSH key can `stop`, `resume`, `revoke` and read the audit log (it cannot widen policy); onboarding needs your `gh` token. Act in this order:

1. Remove the key from the authorized keys the sshd container mounts, and restart that container.
2. Sign out the lost device's sessions on GitHub (Settings, Sessions) and revoke its authorized apps; `gh auth logout` anywhere your `gh` token lives.
3. Stop everything from the cluster, which needs no SSH: `kubectl exec deploy/<broker> -c broker -- terracotta-general stop`.
4. Check `log --since 24h` for `stop`, `resume` or `revoke` you did not run, then add a new key, `resume`, and rotate the Pusher key (step 8) if you saw one.

## 10. Things to know

- **Push budget.** Only accepted pushes count, and the counters are in the gate's memory. There is no reset command: restarting the gate pod clears every count (and the record of which branches the gate pushed, so agents push a branch again before opening its PR). A 429 names the reason and when the oldest counted push ages out.
- **Pushing without the gate (operator only).** The workspace git config rewrites every GitHub push URL to the gate, and the rewrite applies to explicit URLs too. To push yourself (for example a change under `.github/workflows/`, which the Pusher cannot), ignore the global config: `GIT_CONFIG_GLOBAL=/dev/null git push git@github.com:OWNER/REPO.git BRANCH` (the system config has no rewrite). That needs your key in the pod: set `WS_ALLOW_AGENT_FORWARDING=1` in the Sandbox env (default off), connect with `ssh -A`, and run `ws repo push --direct [BRANCH]`, which checks the agent, prints the exact command and never touches the gate. **Exposure:** while the session is open the forwarded socket sits in `/tmp` owned by `agent`, and every process in the pod, an agent included, can use your keys to push and bypass the gate. Forward only for your own session and disconnect afterwards; load the key with `ssh-add -c` (a confirmation on every use; a passphrase alone does not ask again once the agent is unlocked, so check what your agent does per use) or forward a separate agent holding a key scoped to the repos concerned. `ws status --check` WARNs while an agent is forwarded in the session.
- The policy repo (`ta-policy`) holds the live policy, so protect its `main` on GitHub yourself (pull request required, the status check, administrators included); the broker never reads that protection. Agents can push `ta/**` there only if its own `GitRepo` document enables push (with `paths` limiting them to the kinds you let agents edit); the default is to give it no push at all (`grants.push.enabled: false`) and make policy changes yourself.
- Network scope is owned by the Flux Cilium policies for the workspace and fetcher pods (public hosts reachable; LAN, cluster ranges, link-local, metadata and the API server not). TA keeps no egress policy, request route or approval environment.
- Tokens cannot be limited to a branch: the gate's validator is the control, and it is the only barrier (R3). Protect the default branch of every repository the sandbox can write to on GitHub as well; that is your choice and the broker does not check it.
- Read lets the agent read every member repository and send it to any public host, at least the LLM API. Keep the member set narrow.
- A broker restart revokes every live read token at startup; the next request mints another.
- Live read tokens (`read-tokens.json`, 0600, on the broker's own volume) are the one thing the broker writes to disk, so that a crash cannot leave one unrevocable. The sshd container runs as a different uid, in group `tgadmin` (which owns the 0660 admin socket), and mounts only the socket and the shared directory (audit file and operator keys, read-only); it must never mount the state volume.
- Audit tail truncation is not detectable by the chain alone: ship the stdout stream to durable storage, and now and then note the record count and last hash that `status` prints (a shorter log or a different hash at that count means tampering).

## The spec repo's merge PAT (ta-spec-submissions, `ta-v1-scope-reset` A10)

The deterministic `spec-merge` workflow merges guarded spec PRs with a fine-grained PAT: spec repo only, Contents and Pull requests read/write, nothing else, expiry at most one year. Keep it in a GitHub environment limited to the default branch (Settings > Environments), referenced only by `spec-merge`; never a repo-level secret. Write the expiry date here when you create it and set a calendar reminder 30 days before: **expiry: (not created yet)**. A lapsed token makes `spec-merge` fail with a 401 and the PR waits for you; nothing widens. To renew, create a new PAT, replace the environment secret, delete the old one. The admin role's ruleset bypass, if you use rulesets on the spec repo, should be pull-request mode (the PAT acts as you); the broker does not check it.


**The workflows** live in the spec repo (`.github/workflows/`): `spec-validate` (every PR, read-only, no secrets, shows the guard verdict) and `spec-merge` (`workflow_run`, runs from the default branch, holds the PAT secret `SPEC_MERGE_PAT`, serial, never checks out PR content). The guard is `tools/spec_guard.py`; the stores agents may submit to are listed in `stores.yaml` (`specs: true` per store opens `openspec/specs/`, default never).

**Dry-run first.** `spec-merge` only comments `spec-merge: dry-run: would merge (squash)` until you set the repository variable `SPEC_MERGE_LIVE` to `1` (Settings > Secrets and variables > Actions > Variables). Watch a week of dry-run comments, then flip it; set it back to anything else to stop merging at once.

**CI-merged repos.** Give the spec repo a `GitRepo` document with push enabled and `notify: {events: [pr_merged, pr_stalled]}` (no `pr_open`). Then `ws pr open` posts no "ready for review" notice for it; the broker watches the PR every 60 s and posts one chat notice only if the outcome is `needs-human`, `failed` or closed unmerged, or when the PR has no outcome after the watch window (`pr_stalled`). `ws pr status --wait` and `GET /v1/pr-status` report `pending`, `merged`, `needs-human`, `failed` or `closed`.

**A PR that waits.** The newest `spec-merge:` comment names the rule (`needs-human: path-outside`, `size`, ...; the list is `RULES` in `tools/spec_guard.py`) and the PR has the `needs-human` label. Review it as any PR; merge it yourself or close it.

## Workspace tools (WorkspaceTool documents)

The image ships a vetted tool list (`workspace/etc/mise.toml`). Anything else is requested by the agent with `ws tool request` (a pull request to the policy repo that adds `policy/workspace-tools/<name>.yaml`) and approved by merging it. The policy release carries it; the broker serves the list at `GET /v1/workspace-tools`; `ws tool sync` (the supervisor runs it every 6 hours) pins and installs each tool with its checksums, without npm lifecycle scripts or pipx source builds. A removed document removes the pin; installed files stay until `mise prune`.

- Set `WS_POLICY_REPO=<owner>/<policy repo>` in the Sandbox env so `ws tool request` knows where to file the request, and make that repo a member with push enabled (a `GitRepo` document) so the gate opens the pull request.
- Backends are `aqua`, `github` (needs `sha256` per platform), `npm` and `pipx`; versions are exact. Review a request as you would a dependency bump: who publishes the tool, what it runs, whether the version exists. The policy CI installs the tool once on a runner to prove the pin resolves.

