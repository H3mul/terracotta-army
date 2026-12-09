# Operator runbook

What you do by hand, in order.

## 1. Create the reader GitHub App

On the GitHub account or organisation that owns the repositories:

1. Settings, Developer settings, GitHub Apps, New GitHub App.
2. Name it, set any homepage, untick Webhook (Active).
3. Repository permissions: **Contents: Read-only**. **Metadata: Read-only** is added automatically. Nothing else.
4. Where can it be installed: only on this account.
5. Create, then note the **Client ID** (starts with `Iv`).
6. Generate a **private key** (PEM). It is the only secret the broker holds. Treat it as read access to every repository the App can see.
7. Install the App on the account and choose the repositories it may ever see (the policy narrows further, but the App's installation is the outer limit).
   "All repositories" also covers repositories and forks you create later (checked: narrowed tokens still come back as `selected`), but then a leaked key reads every private repository you own, and only the policy narrows it. "Only select repositories" keeps GitHub's own limit.

### No Admin App

There is no third App (D22). A write is either a push-tier token for an repo-onboarded repo (the Pusher, below) or the
operator's own push: fetch the branch from the workspace over SSH and push it from your own machine (no credentials, agent or keys go into the pod); there is no phone approval, no device
flow and no App installed on all repositories. If you ran an earlier release, delete the old Admin App in GitHub
(Settings > Developer settings > GitHub Apps) after the broker release that drops it is running, and remove
`TG_GITHUB_APP_ADMIN_*` from the broker's environment (ignored if left).

### The Pusher App (unattended pushes to `ta/**`)

A second App, whose **private key the broker holds** and whose permissions stop short of administration:

1. Repository permissions **Contents: Read and write** and **Pull requests: Read and write** only. Optionally **Checks**, **Actions** and **Statuses: Read-only** so the agent can see CI on its pull requests (turn on `write.push.ci_read`; add them to the App first, and each installation owner must accept the change, or every token mint fails). Never Administration, Workflows or Secrets; without Workflows GitHub also refuses any push that touches `.github/workflows/**`. Device flow off.
2. Generate a **private key** (PEM). It is a standing credential: the broker mints a 1-hour, one-repo token from it with no prompt, but only for a repo whose rulesets confine the bot to `ta/**` (see "Unattended pushes"). No client secret is needed.
3. Install it only on the repositories the agent may push to unattended. Give the broker its Client ID and key path (`TG_GITHUB_APP_PUSHER_*`); without them the push tier is off.

(An older "writer" App can become the Pusher: keep its key, turn device flow off. The Admin and `WRITER_*` settings are gone.)

## 2. Write the policy

The policy is the broker's `broker.yaml` in `ta-policy`: a merge to its protected `main` is the approval, and the broker applies the file within about 30 seconds of the mounted copy changing (an invalid file is ignored, the last good policy keeps serving). Example:

```yaml
read:
  standing:                 # the sandbox can always read these
    allow: ["myorg/*", "me/dotfiles"]
    deny:  ["myorg/secrets-*"]
  adhoc:                    # readable only on request, for a limited time
    allow: ["me/*"]
    max_ttl: 4h
write:
  deny:  ["me/dotfiles"]     # never in the push tier (writes: see "Unattended pushes")
limits:                     # optional, rolling 24h, ad hoc only (defaults shown)
  grants_per_day: 20
  mints_per_day: 60
```

Patterns are `owner/repo` globs, case-insensitive. `deny` always wins, and also blocks ad hoc grants.

### Access implied by the App installations

Instead of listing every repo, let the GitHub App installations be the allowlist:

```yaml
critical: ["me/ta-policy", "me/terracotta-army"]   # never implied: only an exact name in an allow list reaches them
read:  {implied: true, standing: {allow: ["me/ta-policy", "me/terracotta-army"], deny: ["me/dotfiles"]}}
write: {deny: ["me/dotfiles"], push: {allow: ["me/app"]}}   # push.allow: exact owner/repo names only (patterns are refused)
```

- `read.implied`: every repo the **reader** App is installed on is standing-readable (minus `deny`). A repo you
  install it on shows up within about 2 minutes; remove it and the token is revoked at the next scan.
- **Do first:** in GitHub, switch the reader App installation from "All repositories" to "Only select
  repositories". With "All", every repo in the account, now and later, counts; `status` warns about this.
- A `critical` repo needs its exact name in `read.standing.allow` (a wildcard never reaches it) and is never in the push tier.
- Explicit `allow` patterns still work and add to the implied set.
- The old approved-tier keys (`write.allow`, `write.implied`, `write.permissions`, `write.max_ttl`, `write.default_ttl`) are gone; a policy that sets one is refused with a message (D22). Remove them from `ta-policy` **before** rolling the broker release.
Over a limit, grants are refused and audited; `check` shows usage. Counts reset on restart.
`log --verify` also lists mints or revokes that were started but never finished (a crash mid-call).

### Unattended pushes (the push tier)

`write.push.allow` takes exact names only, and listing a repo is also what vouches for its ruleset bypass lists, which the Pusher's own token cannot read: onboarding checks them with your token, and the PR that lists the repo is the record. The agent gets a 1-hour write token **with no approval**, to push
`ta/<topic>` branches and open pull requests. Your merge is the review. The broker hands the token out only while
GitHub itself keeps the bot inside `ta/**`: it reads the repo's rulesets before every mint, at each renewal and
every 15 minutes, and refuses (fails closed) if it cannot confirm. A repo it refuses gets a 403 whose hint tells the
agent to stop and ask you to push it yourself (SSH into the workspace, your own credentials); there is no approval to
wait for. A chat notice names the onboarding fix.

```yaml
write:
  push:
    allow: ["myname/*"]      # eligible repos; `critical` repos are never in it
    ci_read: false           # true: push tokens also read checks, Actions runs and statuses (log text can contain what CI printed)
    accept_ci: []            # repos whose workflows may run with secrets on ta/** (your decision, recorded here)
    per_repo_per_day: 24
    per_day: 100
    max_concurrent: 4
    profile: {namespace: "ta/**", bypass_admin: true, ci: require-inert}
notify:
  routes: [{repos: ["myname/web*"], channel: web-prs}]   # PR links go to this channel; no route: the controller's default
```

Onboard repos with `scripts/repo-onboard.sh OWNER/REPO...` on your own computer (needs your `ta-policy` checkout, `TA_POLICY=path`, and `gh auth login`). It wraps `ta-policy/tools/repo_onboard.py`: a dry run by default; `--apply` writes the rulesets `ta-confinement` and `ta-confinement-tags`, reads them back, adds the repo to the Pusher and Reader installations, and commits one `write.push.allow` edit on a branch (`--pr` opens the pull request). Merging it turns pushes on (about 30 seconds after the broker sees the file). Re-running on an onboarded repo is safe. Your `gh` token never leaves your machine and the broker has no onboarding writer (A14).

Read-only commands over SSH: `repo-onboard list` (every Pusher repo, confined or why not), `repo-onboard check OWNER/REPO...` (rulesets the script would write, branches outside `ta/**` that become admin-only, workflows that would run with secrets on `ta/**`), `repo-onboard template`. There is no `ws onboard request`: onboarding is yours. A `notify.routes` entry is added by hand.

The rulesets lock every branch and tag outside `ta/**` (create, update, delete, force-push) for everyone except the
repository admin role, which is you: you can still push to `main` and override. The bot is not an admin, so it can neither push
the default branch nor merge a pull request. `repo-onboard` cannot fix a workflow that would run with secrets on a `ta/**`
**App setup feedback.** The broker compares the Reader's and the Pusher's real permissions (`GET /app`) and what each installation has accepted with what it will ask for, at start, hourly, and at once (once a minute at most) after a refused token mint. A mismatch shows as `APP SETUP:` lines in `status`, an `app-warning` audit record, and a chat notice, each saying what to change by hand and where: a missing permission (for example Checks, Actions or Commit statuses when `ci_read` is on), a permission the Pusher must never hold (Administration, Workflows, Secrets) or the Reader holding write, an installation owner who has not accepted new permissions, or a key GitHub rejects. The Admin App has no key to inspect, so a refused narrowing raises a warning listing what to check, cleared by the next success. The sandbox only ever sees the generic refusal.

**Installing the Apps.** By hand, in GitHub (Settings > Applications > the App > Configure): the Pusher App on each repo you onboard (and on `ta-policy`), and `ta-policy`'s `tools/repo_onboard.py` prints the repo names and the settings links for it, then waits for you (no credential can do it, not the `gh` login, not the App's own token: `ta-v1-scope-reset` A16). The broker tried to do this itself with your phone login, but GitHub answers 403 to that call for an App user token (probe 1.8, `ta-branch-confined-write` D19), so the code is switched off and `auto_install` is not a policy key any more. An install the broker cannot see is reported as `admin-install-refused (HTTP 403)` or `Pusher not installed`, with the settings link.

push: add `branches-ignore: ['ta/**']` to it, or list the repo under `accept_ci`. `status` and `check` show push tokens and why a repo is
refused; `stop` revokes them and suspends the Pusher installations too.

With `write.push.ci_read: true` (and the Pusher App's read permissions, see above) the agent then runs `ws ci` to see its branch's checks and the log tail of failed ones, and fixes them on the same `ta/**` branch (exit codes: 0 passing, 1 failing, 3 running, 4 not readable). After a pull request, the agent runs `ws pr`; the broker reads that PR from GitHub (it must be open, same repo, branch under `ta/**`) and the
controller posts its link to the project's channel, or the default one. Titles are posted as plain text only.

### Private repos on a plan without rulesets (the git gate)

GitHub refuses rulesets on a private repo unless the plan allows them (the API answers 403 "Upgrade to GitHub Pro or make
this repository public"). Such a repo cannot take the push tier; it takes the git gate instead (`docs/general.md` 6.4b).

1. Install the Pusher App on the repo and list it, from your machine: `scripts/repo-onboard.sh OWNER/REPO --gate` (dry run), then
   `--apply --pr`. It installs both Apps, writes **no rulesets** (and says so) and drafts one `write.push.gate` edit. Merge the PR.
   A public repo is refused (it takes the standard profile, which is stronger); a repo in `allow` or `critical` is refused.
2. Run the gate: the `terracotta-gate` HelmRelease (homelab repo) runs `terracotta-general gate` with the Pusher key and the policy
   file only. Settings: `TG_GATE_PORT` (8081), `TG_GATE_CACHE_DIR`, `TG_GATE_CACHE_MAX` (bytes, 20 GiB), `TG_GATE_REPO_MAX` (5 GiB),
   `TG_GATE_MAX_PUSH` (256 MiB), `TG_AUDIT_FILE`. The workspace needs `TG_GATE` (default `http://terracotta-gate:8081`) and egress to it.
3. Existing checkouts: `ws remote refresh` points their pushes at the gate (new `ws clone`s do it themselves).
4. Check it: `ta repo-onboard check OWNER/REPO` shows the gate profile; push a `ta/<topic>` branch from the workspace and open the PR
   with `ws pr`; a push to the default branch must come back `remote: gate: push refused by rule ref-allowed`.

Cache: nothing to back up. Eviction is automatic (`gate-evict` in the audit log); deleting the volume costs a re-fetch per repo. The
gate's audit log is its own hash chain; read it like the broker's.

## 3. Run the broker

One image, two containers in one pod (or two services in Compose): the daemon and the operator sshd.

| Setting | Meaning |
|---|---|
| `TG_POLICY_PATH` | path to the mounted policy file (`broker.yaml` from `ta-policy`); polled and applied on change |
| `TG_SANDBOX_IDENTITY` | the one ServiceAccount allowed to call the sandbox API, `system:serviceaccount:<ns>:<name>` |
| `TG_GITHUB_APP_READER_KEY_PATH` | the path to the Reader App's PEM. Its Client ID is `github_apps.reader.client_id` in the policy (the env `TG_GITHUB_APP_READER_CLIENT_ID` is only a fallback while the policy has none) |
| `TG_GITHUB_APP_PUSHER_KEY_PATH` | the path to the Pusher App's PEM; with it and `github_apps.pusher.client_id` in the policy (or the env fallback `TG_GITHUB_APP_PUSHER_CLIENT_ID`) the push tier is on, else off. Its tokens are kept in `push-tokens.json` beside the state file (`TG_PUSH_TOKENS_PATH`) and revoked at start |
| `TG_POLICY_REPO`, `TG_POLICY_FILE` | optional: `owner/ta-policy` and the file in it (default `deploy/broker.yaml`); `repo-onboard apply` opens its policy PR there (off when unset: add the repos to `write.push.allow` yourself) |
| `TG_CONTROLLER_IDENTITY` | the one ServiceAccount (`system:serviceaccount:<ns>:<name>`) allowed to read `/c/v1/pending`; unset, that route refuses everyone |
| `TG_OPERATOR_GITHUB_USERS` | space or comma separated GitHub logins whose SSH keys (`github.com/<login>.keys`) become operator keys; refreshed at start and every 6 hours, keys from the static `authorized_keys` file still work. The first login is the **administrator** (shown by `status`): the default owner of every critical repo, so those need no CODEOWNERS file |
| `TG_STATE_PATH` | where the last applied policy and stop flag persist; mount a small volume (default `/var/lib/terracotta/state.json`) |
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

Operator keys can come from your GitHub account instead of (or as well as) the static file: set `TG_OPERATOR_GITHUB_USERS`, and run `keys refresh` over SSH to pull them now. A refresh that fails or finds no keys keeps the previous ones. Anyone who can add a key to that account can then log in, so use a strong GitHub login (it already gates write approval). The workspace does the same for its own sshd with `WS_GITHUB_USERS` (`ws keys refresh`).

The sshd container needs your public key(s) at `/etc/terracotta/authorized_keys`, and a volume at `/var/lib/terracotta-ssh` so its host key persists. Run both containers read-only, as non-root, with no capabilities (the Compose harness does).

The workspace calls the broker with its projected ServiceAccount token (audience `terracotta-general`); the broker checks it with TokenReview, so its ServiceAccount needs only the `system:auth-delegator` role.

## 4. Log in

```
ssh -p 2222 tg@<broker-host>            # interactive prompt, easy on a phone
ssh -p 2222 tg@<broker-host> status     # or one command at a time
```

Only the operator commands exist there; anything else is refused.

## 5. First start

A broker with no valid policy file and no saved state denies everything.

```
policy show                # the policy in force, when it was applied, and whether the file is currently invalid
status                     # standing read set and active grants
check owner/repo           # why a repo is allowed or denied, and whether its default branch is protected
```

There is no approve step: review happens in the `ta-policy` PR. Revoke grants a change forbids and the stop flag work as before.

## 6. Day to day

```
grant read owner/repo [30m]   # time-boxed read of a private repo outside the standing list
setup owner/repo            # read grant if needed, then the `ws clone` line for the sandbox
revoke owner/repo [push]     # take it back now (the token is revoked at GitHub too)
log --since 1h                # recent events (needs the audit file)
log --verify                  # check the audit hash chain
```

**Writes.** An repo-onboarded repo needs nothing from you. For any other repo the agent's push is refused with a hint and the agent tells you; fetch the branch on your own machine and push it with your own credentials:

    git fetch ssh://agent@workspace/workspace/dev/<project> ta/<topic>:ta/<topic>   # then: git push origin ta/<topic>

Do not forward your ssh-agent or copy keys or a `gh` token into the pod (R37). Nothing is approved on a phone and no write token is held by the broker for it.

When a workspace git command fails, its message begins `terracotta:` and says why. Show it to the agent's user; a new push asks again.

## 7. Emergency stop

```
stop      # revokes grants, drops tokens, suspends the App's installations, blocks serving
resume    # lifts it; standing read refreshes
```

`stop` survives a restart. If it prints `INCOMPLETE`, serving is already blocked locally; run it again once GitHub is reachable.

## 8. Rotating keys

1. In the App settings generate a new private key.
2. Replace the secret the broker mounts and restart the broker (grants are in memory and end; standing read refreshes on start).
3. Delete the old key in the App settings.

## 9. Lost phone or leaked operator key

Your SSH key can start read grants and onboard repos (with a `gh` token you hold). Act in this order:

1. Remove the key from the authorized keys the sshd container mounts, and restart that container.
2. Sign out the lost device's sessions on GitHub (Settings, Sessions) and revoke its authorized apps; `gh auth logout` anywhere your `gh` token lives.
3. Stop everything from the cluster, which needs no SSH: `kubectl exec deploy/<broker> -c broker -- terracotta-general stop`.
4. Check `log --since 24h` for grants you did not make, then add a new key, `resume`, and rotate the Pusher key (step 8) if you saw one.

## 10. Things to know

- The policy repo (`ta-policy`) holds the broker policy, so its `main` must be protected as its README says: pull request required, the status check `check`, administrators included (admin-role bypass in pull-request mode only). Agents push `ta/**` there only under the path-restricted entry (D22b, not built yet); until then keep it in `write.deny` and make policy changes yourself.
- Network scope is owned by the Flux Cilium policies for the workspace and fetcher pods (public hosts reachable; LAN, cluster ranges, link-local, metadata and the API server not). TA keeps no egress policy, request route or approval environment.
- Tokens cannot be limited to a branch. Protect the default branch of every repository the sandbox can write to. `check` reports it.
- Standing read lets the agent read every allowlisted repository and send it to any public host, at least the LLM API. Keep the allowlist narrow.
- A broker restart ends all grants (push tokens still held are revoked at startup). Standing read comes back within a minute.
- Live scoped tokens, push and read (`push-tokens.json`, `read-tokens.json`, 0600, on the broker's own volume) are the one thing the broker writes to disk, so that a crash cannot leave one unrevocable. The sshd container runs as a different uid, in group `tgadmin` (which owns the 0660 admin socket), and mounts only the socket and the shared directory (audit file and operator keys, read-only); it must never mount the state volume.
- Audit tail truncation is not detectable by the chain alone: ship the stdout stream to durable storage, and now and then note the record count and last hash that `status` prints (a shorter log or a different hash at that count means tampering).

## The spec repo's merge PAT (ta-spec-submissions, `ta-v1-scope-reset` A10)

The deterministic `spec-merge` workflow merges guarded spec PRs with a fine-grained PAT: spec repo only, Contents and Pull requests read/write, nothing else, expiry at most one year. Keep it in a GitHub environment limited to the default branch (Settings > Environments), referenced only by `spec-merge`; never a repo-level secret. Write the expiry date here when you create it and set a calendar reminder 30 days before: **expiry: (not created yet)**. A lapsed token makes `spec-merge` fail with a 401 and the PR waits for you; nothing widens. To renew, create a new PAT, replace the environment secret, delete the old one. The admin role's ruleset bypass must be pull-request mode (the PAT acts as you): check with `repo-onboard check OWNER/openspec`.


**The workflows** live in the spec repo (`.github/workflows/`): `spec-validate` (every PR, read-only, no secrets, shows the guard verdict) and `spec-merge` (`workflow_run`, runs from the default branch, holds the PAT secret `SPEC_MERGE_PAT`, serial, never checks out PR content). The guard is `tools/spec_guard.py`; the stores agents may submit to are listed in `stores.yaml` (`specs: true` per store opens `openspec/specs/`, default never).

**Dry-run first.** `spec-merge` only comments `spec-merge: dry-run: would merge (squash)` until you set the repository variable `SPEC_MERGE_LIVE` to `1` (Settings > Secrets and variables > Actions > Variables). Watch a week of dry-run comments, then flip it; set it back to anything else to stop merging at once.

**Enabling `ci_merge`.** Add the spec repo to `write.push.gate` (private repo without rulesets) or the push tier, and to `write.push.ci_merge` (patterns; a critical repo is refused at load). Then `ws pr` posts no "ready for review" notice for it; the broker watches the PR every 60 s and posts one chat notice only if the outcome is `needs-human`, `failed` or closed unmerged. `ws pr --wait` and `GET /v1/pr-status` report `pending`, `merged`, `needs-human`, `failed` or `closed`.

**A PR that waits.** The newest `spec-merge:` comment names the rule (`needs-human: path-outside`, `size`, ...; the list is `RULES` in `tools/spec_guard.py`) and the PR has the `needs-human` label. Review it as any PR; merge it yourself or close it.
