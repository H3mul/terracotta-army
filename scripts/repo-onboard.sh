#!/usr/bin/env bash
# Repo-onboard a repo for unattended agent pushes with your own `gh` login (D21).
# This script is only the OAuth provider: it hands your gh token to the broker over the operator SSH, and the
# broker does every step (rulesets, read-back, Pusher and Reader installs, one policy PR) in `repo-onboard apply`.
# Only an OAuth token such as gh's can add a repo to an App installation; the broker holds it for this one call.
#
#   scripts/repo-onboard.sh OWNER/REPO...     env: BROKER_SSH='ssh -p 2222 ta@host'
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: repo-onboard.sh OWNER/REPO..." >&2; exit 2; }
broker="${BROKER_SSH:?set BROKER_SSH, e.g. 'ssh -p 2222 ta@host'}"

echo "Repo-onboarding $* for unattended agent pushes to ta/**."
echo "This sends your gh token (OAuth, full repo scope; $(gh api user -q .login)) to the broker for this one run. The broker uses it to:"
echo "  - write the rulesets ta-confinement and ta-confinement-tags (agents: ta/** only; main, tags, other branches admin-only)"
echo "  - add each repo to the Pusher and Reader App installations"
echo "  - open one pull request on the policy repo adding them to write.push.allow (merging it turns pushes on)"
echo "The token is held in memory for the call; the broker never logs or stores it, and does not revoke it (it is your gh login)."
read -r -p "Continue? [y/N] " ok; [ "$ok" = y ] || exit 1

gh auth token | $broker repo-onboard apply "$@" --token-stdin
