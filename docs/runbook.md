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

### The Admin App (needed for `grant write` and `onboard`)

A second App with **no private key**, used only through your own login on your phone:

1. Same steps, but repository permissions **Administration: Read and write**, **Contents: Read and write** and **Pull requests: Read and write**, and tick **Enable Device Flow**.
2. Leave **Expire user authorization tokens** enabled.
3. Generate a **client secret**; do **not** generate a private key. The secret alone gives no access (it only narrows and revokes tokens a login already made).
4. Install it on `ta-policy` and, if `auto_install` is off, on every repository you will onboard (with it on, `onboard` adds the repos itself). Its tokens are one repository at a time, phone-approved, and the broker narrows each to what the job needs (`contents` and `pull_requests` for a write, `administration` alone for the rulesets; `contents` and `pull_requests` on `ta-policy` for the policy PR).
5. Give the broker its Client ID and the client secret (`TG_GITHUB_APP_ADMIN_*`). Without both, `grant write` and `onboard` are off.

### The Pusher App (unattended pushes to `ta/**`)

A third App, whose **private key the broker holds** and whose permissions stop short of administration:

1. Repository permissions **Contents: Read and write** and **Pull requests: Read and write** only. Optionally **Checks**, **Actions** and **Statuses: Read-only** so the agent can see CI on its pull requests (turn on `write.push.ci_read`; add them to the App first, and each installation owner must accept the change, or every token mint fails). Never Administration, Workflows or Secrets; without Workflows GitHub also refuses any push that touches `.github/workflows/**`. Device flow off.
2. Generate a **private key** (PEM). It is a standing credential: the broker mints a 1-hour, one-repo token from it with no prompt, but only for a repo whose rulesets confine the bot to `ta/**` (see "Unattended pushes"). No client secret is needed.
3. Install it only on the repositories the agent may push to unattended. Give the broker its Client ID and key path (`TG_GITHUB_APP_PUSHER_*`); without them the push tier is off.

(An older single "writer" App is the Pusher or the Admin App now: keep its key and drop device flow to make it the Pusher, or create the Admin App new. `TG_GITHUB_APP_WRITER_*` is still read as the Admin settings for one release.)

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
write:                      # phone-approved, one repo at a time
  allow: ["me/*"]
  deny:  ["me/dotfiles"]
  max_ttl: 2h
  default_ttl: 30m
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
write: {implied: true, allow: ["me/ta-policy", "me/terracotta-army"], deny: ["me/dotfiles"]}
```

- `read.implied`: every repo the **reader** App is installed on is standing-readable (minus `deny`). A repo you
  install it on shows up within about 2 minutes; remove it and the token is revoked at the next scan.
- `write.implied`: a repo the reader App is installed on may ask for write approval; the **Admin** App must also
  be installed on it, which the broker checks after your login (`writer-not-installed` otherwise, and GitHub's own
  token exchange enforces it too). The approval on your phone is still needed every time.
- **Do first:** in GitHub, switch the reader App installation from "All repositories" to "Only select
  repositories". With "All", every repo in the account, now and later, counts; `status` warns about this.
- A `critical` repo needs its exact name in `allow` (a wildcard never reaches it), and a write grant on it is refused
  unless its default branch is protected (a write token cannot be limited to a branch). Check "include
  administrators" in the protection rule: the token acts as you.
- Explicit `allow` patterns still work and add to the implied set.
Over a limit, grants are refused and audited; `check` shows usage. Counts reset on restart.
`log --verify` also lists mints or revokes that were started but never finished (a crash mid-call).

### Unattended pushes (the push tier)

For a repo you list under `write.push.allow`, the agent gets a 1-hour write token **with no approval**, to push
`ta/<topic>` branches and open pull requests. Your merge is the review. The broker hands the token out only while
GitHub itself keeps the bot inside `ta/**`: it reads the repo's rulesets before every mint, at each renewal and
every 15 minutes, and refuses (fails closed) if it cannot confirm. A repo it refuses falls back to the approved
tier if `write.allow` admits it, and a chat notice names the fix.

```yaml
write:
  push:
    allow: ["myname/*"]      # eligible repos; `critical` repos are never in it
    ci_read: false           # true: push tokens also read checks, Actions runs and statuses (log text can contain what CI printed)
    auto_install: true       # onboard adds the Admin and Pusher Apps to a repo it onboards (false: you install them by hand)
    accept_ci: []            # repos whose workflows may run with secrets on ta/** (your decision, recorded here)
    per_repo_per_day: 24
    per_day: 100
    max_concurrent: 4
    profile: {namespace: "ta/**", bypass_admin: true, ci: require-inert}
notify:
  routes: [{repos: ["myname/web*"], channel: web-prs}]   # PR links go to this channel; no route: the controller's default
```

Onboard repos with `onboard` over SSH (one phone login covers up to 20 repos):

- `onboard list`: every Pusher repo and whether it is confined, or why not.
- `onboard check OWNER/REPO...`: a dry run (no login): the rulesets it would write, the Apps it would install, branches outside `ta/**` that become admin-only, and workflows that would run with secrets on `ta/**`.
- `onboard apply OWNER/REPO...`: prints the repo list and what approving implies, then a code to enter on your phone. Per repo the broker installs the Admin App if missing, writes the rulesets `ta-confinement` (branches) and `ta-confinement-tags`, re-reads them, and only then installs the Pusher App; every token is revoked at once. Once for the whole batch it opens **one pull request** on `ta-policy` adding the repos to `write.push.allow`: merging it is what turns unattended pushes on (about 30 seconds after the broker sees the file). It also posts one chat notice with the list and the PR link. Repos already matched by `allow`, critical or denied repos get no entry, and the printout says why.
- `onboard template`: prints the ruleset JSON from the live profile; `scripts/onboard.sh` uses it.

**Requested by the agent (a chat card).** From the workspace the agent can run `ws onboard request OWNER/REPO...` (then `ws onboard status ID`). It starts the same login, but the code goes to a card in the approvals channel, not to the agent: the card names the repos and says what approving does (writes the `ta/**` rulesets; no App installs, no policy change). Only repos already allowed by `write.push.allow` (and not denied or critical) with the Pusher App installed are accepted, at most 5, one open request at a time, 10 a day; the policy is checked again after you approve. The agent sees only a generic refusal. The Admin App must already be on the repo (this path never installs). New repos still go through `onboard apply` from your SSH session.

The policy PR needs `TG_POLICY_REPO` (`owner/ta-policy`) and optionally `TG_POLICY_FILE` (default `deploy/broker.yaml`); the Admin App must be installed on that repo. Without `TG_POLICY_REPO` the repos are onboarded but you add them to `write.push.allow` yourself. The edit is one inserted line (comments stay); a file whose `write.push.allow` list the broker cannot edit safely gets no PR and the printout gives the line to add. A `notify.routes` entry is added by hand.

**From your own computer (no broker).** `scripts/onboard.sh OWNER/REPO [--admin-installation ID] [--pusher-installation ID]` does the same with your `gh` login (admin on the repo, write on `ta-policy`): ruleset JSON from the broker (`ssh ... onboard template`, or `TEMPLATE=file.json`), `gh api` to create or update the rulesets, `gh api -X PUT /user/installations/ID/repositories/REPO_ID` for the installs when you give the ids (GitHub's settings page shows them in the URL), and `gh pr create` for the `ta-policy` change. It is a plain script: read it before running it.

The rulesets lock every branch and tag outside `ta/**` (create, update, delete, force-push) for everyone except the
repository admin role, which is you: you can still push to `main` and override. The bot is not an admin, so it can neither push
the default branch nor merge a pull request. `onboard` cannot fix a workflow that would run with secrets on a `ta/**`
**App setup feedback.** The broker compares the Reader's and the Pusher's real permissions (`GET /app`) and what each installation has accepted with what it will ask for, at start, hourly, and at once (once a minute at most) after a refused token mint. A mismatch shows as `APP SETUP:` lines in `status`, an `app-warning` audit record, and a chat notice, each saying what to change by hand and where: a missing permission (for example Checks, Actions or Commit statuses when `ci_read` is on), a permission the Pusher must never hold (Administration, Workflows, Secrets) or the Reader holding write, an installation owner who has not accepted new permissions, or a key GitHub rejects. The Admin App has no key to inspect, so a refused narrowing raises a warning listing what to check, cleared by the next success. The sandbox only ever sees the generic refusal.

**Installing the Apps.** With `auto_install: true` (the default), `onboard apply` also adds the repo to the Admin installation (before narrowing) and, only after the rulesets re-read as confined, to the Pusher installation, using your phone login; installations on *all repositories* need nothing. A repo that no App can see yet (a private repo none of Reader, Pusher, Admin covers) has no discoverable id, so onboard says `admin-install-refused`: add it to one installation by hand once. If GitHub refuses the install, the result names the App still missing and the audit records `install-refused`. Set `auto_install: false` to keep installs manual. (Unverified against real GitHub: probe 1.8 in `ta-branch-confined-write`.)

push: add `branches-ignore: ['ta/**']` to it, or list the repo under `accept_ci`. `status` and `check` show push tokens and why a repo is
refused; `stop` revokes them and suspends the Pusher installations too.

With `write.push.ci_read: true` (and the Pusher App's read permissions, see above) the agent then runs `ws ci` to see its branch's checks and the log tail of failed ones, and fixes them on the same `ta/**` branch (exit codes: 0 passing, 1 failing, 3 running, 4 not readable). After a pull request, the agent runs `ws pr`; the broker reads that PR from GitHub (it must be open, same repo, branch under `ta/**`) and the
controller posts its link to the project's channel, or the default one. Titles are posted as plain text only.

## 3. Run the broker

One image, two containers in one pod (or two services in Compose): the daemon and the operator sshd.

| Setting | Meaning |
|---|---|
| `TG_POLICY_PATH` | path to the mounted policy file (`broker.yaml` from `ta-policy`); polled and applied on change |
| `TG_SANDBOX_IDENTITY` | the one ServiceAccount allowed to call the sandbox API, `system:serviceaccount:<ns>:<name>` |
| `TG_GITHUB_APP_READER_CLIENT_ID`, `TG_GITHUB_APP_READER_KEY_PATH` | the App's Client ID, and the path to its PEM |
| `TG_GITHUB_APP_ADMIN_CLIENT_ID`, `TG_GITHUB_APP_ADMIN_SECRET_PATH` | the Admin App's Client ID, and the path to a file holding its client secret (both, or `grant write` and `onboard` are off) |
| `TG_GITHUB_APP_PUSHER_CLIENT_ID`, `TG_GITHUB_APP_PUSHER_KEY_PATH` | the Pusher App's Client ID and the path to its PEM (both, or the push tier is off). Its tokens are kept in `push-tokens.json` beside the state file (`TG_PUSH_TOKENS_PATH`) and revoked at start |
| `TG_POLICY_REPO`, `TG_POLICY_FILE` | optional: `owner/ta-policy` and the file in it (default `deploy/broker.yaml`); `onboard` opens its policy PR there |
| `TG_WRITE_TOKENS_PATH` | where live write tokens are kept until revoked (default `write-tokens.json` beside `TG_STATE_PATH`; 0600, broker volume only). Read and standing tokens are kept the same way in `read-tokens.json` beside it, and everything in it is revoked at start |
| `TG_CONTROLLER_IDENTITY` | the one ServiceAccount (`system:serviceaccount:<ns>:<name>`) allowed to read `/c/v1/pending`; unset, that route refuses everyone |
| `TG_OPERATOR_GITHUB_USERS` | space or comma separated GitHub logins whose SSH keys (`github.com/<login>.keys`) become operator keys; refreshed at start and every 6 hours, keys from the static `authorized_keys` file still work. The first login is the **administrator** (shown by `status`): the default owner of every critical repo, so those need no CODEOWNERS file |
| `TG_STATE_PATH` | where the last applied policy and stop flag persist; mount a small volume (default `/var/lib/terracotta/state.json`) |
| `TG_AUDIT_FILE` | optional audit file (the audit log always goes to stdout); set it on both containers, in the **shared** directory (`/var/lib/terracotta-shared`, read-write for the broker, read-only for sshd), so `log` works over SSH and a full audit disk cannot break the state or token files |
| `TG_ADMIN_SOCKET` | admin unix socket, shared with the sshd container (default `/run/terracotta/admin.sock`) |

On the homelab cluster (Flux repo `cluster/terracotta-army/`) the broker's GitHub secret is sealed straight from the files, so the plain secret never lands on disk:

```
kubectl create secret generic terracotta-general-github -n terracotta-army \
  --from-file=reader.pem=<reader key>.pem --from-file=writer-secret=<file holding the writer client secret> \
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
grant write owner/repo [30m]  # prints a code: open github.com/login/device on your phone and enter it
setup owner/repo --write      # read grant if needed, then write, then the `ws clone` line for the sandbox
revoke owner/repo [write]    # take it back now (the token is revoked at GitHub too)
log --since 1h                # recent events (needs the audit file)
log --verify                  # check the audit hash chain
```

`grant write` waits up to 5 minutes for you to approve on GitHub's page (check it names the writer App), then exits 0 (granted), 3 (denied) or 4 (expired). The broker narrows the approved token to that one repo, revokes the parent at once, and revokes the narrowed token when the grant ends. GitHub gives that token 8 hours regardless of the TTL you chose, so the revoke is what enforces it; `log --verify` and the audit show every attempt.

**Approving from the phone (no SSH).** The agent's `git push` starts the approval itself: the credential helper waits (up to about 5 minutes) while the broker runs the device flow. The `terracotta-controller` posts a card to Mattermost with the code and `github.com/login/device`; open it, enter the code, approve, and the push completes. The card is edited to "Approved" or "Not granted (reason)". The broker accepts only a login listed in `TG_OPERATOR_GITHUB_USERS`. The controller needs `TC_BROKER`, `TC_TOKEN_PATH` (its projected ServiceAccount token, audience `terracotta-general`), `TC_MM_URL`, `TC_MM_TOKEN_PATH` (a Mattermost bot token) and `TC_MM_CHANNEL` (the channel's name, or `id:<channel id>`; the bot must be a member, and `TC_MM_TEAM` names the team only if several of its teams have a channel of that name); it has no inbound port. In the cluster: create a Mattermost bot (System Console, Integrations, Bot Accounts, role Member; invite it to the private approvals channel), then seal its token and the channel name (the name is not secret; it sits in the same secret for convenience): `kubectl -n terracotta-army create secret generic terracotta-controller-mattermost --from-literal=token=BOT_TOKEN --from-literal=channel=CHANNEL_NAME --dry-run=client -o yaml | kubeseal -o yaml > cluster/terracotta-army/sealed-secret-terracotta-controller-mattermost.yaml`. Then set the image digest in `deployment-terracotta-controller.yaml`. Without it, `grant write` over SSH still works.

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

The writer App has no key. To rotate its client secret: generate a new one in the App settings, replace the file the broker mounts, restart the broker (a restart revokes any write token still held, using the old secret first, so rotate when no write grant is open), then delete the old secret.

## 9. Lost phone or leaked operator key

Your SSH key can start grants; it cannot approve write (that needs your GitHub login on the phone). Act in this order:

1. Remove the key from the authorized keys the sshd container mounts, and restart that container.
2. Sign out the phone's sessions on GitHub (Settings, Sessions) and revoke its authorized apps.
3. Stop everything from the cluster, which needs no SSH: `kubectl exec deploy/<broker> -c broker -- terracotta-general stop`.
4. Check `log --since 24h` for grants you did not make, then add a new key, `resume`, and rotate the writer client secret (step 8) if you saw one.

## 10. Things to know

- Only approve a device code the broker just printed on your own SSH session, and check that GitHub's page names the writer App. A client ID is not secret, so anything with GitHub egress could start a device flow of its own and ask you to approve it; that token would reach every repository the writer App is installed on.
- The egress policy repo (`ta-policy`) is the one repository whose write grant widens the workspace's own reach, so its `main` must be protected exactly as its README says: pull request required, status checks `check` and `approve`, administrators included, and the `egress-approval` environment with you as the reviewer. The agent's token has no `actions` permission and cannot press that button. Any other repo that holds policy belongs in `write.deny`.
- Egress is closed. The workspace reaches only the hosts in `ta-policy`'s `egress/workspace.toml`; the agent asks for more with `ws egress request` (a PR you review), after you give it a write grant for `ta-policy`.
- Tokens cannot be limited to a branch. Protect the default branch of every repository the sandbox can write to. `check` reports it.
- Standing read lets the agent read every allowlisted repository and send it to anything the egress policy allows, at least the LLM API. Keep the allowlist narrow.
- A broker restart ends all grants (write tokens still held are revoked at startup). Standing read comes back within a minute.
- Live scoped tokens, write and read (`write-tokens.json`, `read-tokens.json`, 0600, on the broker's own volume) are the one thing the broker writes to disk, so that a crash cannot leave one unrevocable. The sshd container runs as a different uid, in group `tgadmin` (which owns the 0660 admin socket), and mounts only the socket and the shared directory (audit file and operator keys, read-only); it must never mount the state volume.
- Audit tail truncation is not detectable by the chain alone: ship the stdout stream to durable storage, and now and then note the record count and last hash that `status` prints (a shorter log or a different hash at that count means tampering).
