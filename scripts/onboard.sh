#!/usr/bin/env bash
# Manual `ta onboard` from your own computer, with your own `gh` login (admin on the repo, write on the policy repo).
# Same steps as the broker's `onboard apply`: rulesets, App installs, one PR adding the repo to write.push.allow.
#
#   scripts/onboard.sh OWNER/REPO [--admin-installation ID] [--pusher-installation ID]
#
# Env: POLICY_REPO (default: $(gh api user -q .login)/ta-policy), POLICY_FILE (default deploy/broker.yaml),
#      TEMPLATE (a file with the ruleset JSON; default: ask the broker over ssh: BROKER_SSH='ssh -p 2222 ta@host').
set -euo pipefail

repo="${1:?usage: onboard.sh OWNER/REPO [--admin-installation ID] [--pusher-installation ID]}"; shift
admin_inst="" pusher_inst=""
while [ $# -gt 0 ]; do
  case "$1" in
    --admin-installation) admin_inst="$2"; shift 2;;
    --pusher-installation) pusher_inst="$2"; shift 2;;
    *) echo "unknown argument $1" >&2; exit 2;;
  esac
done
policy_repo="${POLICY_REPO:-$(gh api user -q .login)/ta-policy}"
policy_file="${POLICY_FILE:-deploy/broker.yaml}"

echo "Onboarding $repo for unattended agent pushes to ta/**. This will:"
echo "  - write the rulesets ta-confinement and ta-confinement-tags on $repo (agents: ta/** only; main, tags, other branches admin-only)"
echo "  - add $repo to the Admin and Pusher App installations if you passed their ids"
echo "  - open a pull request on $policy_repo adding it to write.push.allow (merging it turns pushes on)"
read -r -p "Continue? [y/N] " ok; [ "$ok" = y ] || exit 1

tmpl="${TEMPLATE:-}"
if [ -z "$tmpl" ]; then
  tmpl="$(mktemp)"; trap 'rm -f "$tmpl"' EXIT
  ${BROKER_SSH:?set BROKER_SSH (or TEMPLATE) to get the ruleset JSON} onboard template > "$tmpl"
fi

# 1. rulesets: update by name, else create
have="$(gh api "repos/$repo/rulesets?per_page=100&includes_parents=false")"
jq -c '.[]' "$tmpl" | while read -r body; do
  name="$(jq -r .name <<<"$body")"
  id="$(jq -r --arg n "$name" '.[] | select(.name==$n) | .id' <<<"$have")"
  if [ -n "$id" ]; then gh api -X PUT "repos/$repo/rulesets/$id" --input - <<<"$body" >/dev/null
  else gh api -X POST "repos/$repo/rulesets" --input - <<<"$body" >/dev/null; fi
  echo "ruleset $name: written"
done

# 2. installs (classic-token PUT; needs the installation ids, shown in the App's settings URL)
repo_id="$(gh api "repos/$repo" -q .id)"
for pair in "Admin:$admin_inst" "Pusher:$pusher_inst"; do
  app="${pair%%:*}" id="${pair#*:}"
  if [ -z "$id" ]; then echo "$app App: no id given; install it on $repo yourself (GitHub: Settings > Applications)"; continue; fi
  gh api -X PUT "user/installations/$id/repositories/$repo_id" >/dev/null && echo "$app App: installed" \
    || echo "$app App: GitHub refused; install it on $repo yourself" >&2
done

# 3. policy PR: add one line under write.push.allow (block list), on a branch
base="$(gh api "repos/$policy_repo" -q .default_branch)"
work="$(mktemp -d)"; trap 'rm -rf "$work" "${tmpl:-}"' EXIT
gh repo clone "$policy_repo" "$work" -- -q --depth 1
cd "$work"
python3 - "$policy_file" "$repo" <<'PY'
import re, sys
path, repo = sys.argv[1], sys.argv[2]
lines = open(path).read().split("\n")
ind = lambda l: len(l) - len(l.lstrip())
# the block-style `allow:` list inside `write: / push:` (not read.standing.allow)
w = next((i for i, l in enumerate(lines) if re.fullmatch(r"write:\s*(#.*)?", l)), None)
p = next((i for i in range(w + 1, len(lines)) if w is not None and re.fullmatch(r" +push:\s*(#.*)?", lines[i])), None)
a = next((i for i in range(p + 1, len(lines)) if p is not None and re.fullmatch(r" +allow:\s*(#.*)?", lines[i])
         and ind(lines[i]) > ind(lines[p])), None)
if a is None or not re.match(r" *- ", lines[a + 1] if a + 1 < len(lines) else ""):
    sys.exit(f"{path}: no block-style write.push.allow list; add '{repo}' to it by hand")
j = a + 1
while j < len(lines) and re.match(r" *- ", lines[j]):
    if re.fullmatch(rf" *- {re.escape(repo)}\s*(#.*)?", lines[j]):
        sys.exit(f"{repo} is already listed")
    j += 1
lines.insert(j, re.match(r" *", lines[a + 1]).group() + f"- {repo}")
open(path, "w").write("\n".join(lines))
PY
git diff --stat
branch="onboard/${repo//\//-}"
git checkout -q -b "$branch"; git commit -qam "Onboard $repo for agent pushes"; git push -q origin "$branch"
gh pr create --base "$base" --head "$branch" --title "Onboard for agent pushes: $repo" \
  --body "Adds \`$repo\` to \`write.push.allow\`. Merging is the approval."
