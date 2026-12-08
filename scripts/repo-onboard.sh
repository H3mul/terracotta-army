#!/usr/bin/env bash
# Repo-onboard repos for unattended agent pushes. Thin wrapper: the one onboarding path is
# ta-policy/tools/repo_onboard.py, run here with your own `gh` login (ta-v1-scope-reset A14).
# The broker never sees your token and never writes rulesets, installs or policy PRs.
#
#   scripts/repo-onboard.sh OWNER/REPO... [--apply] [--pr] [--critical|--gate] [--fork [ORG[/NAME]]]
#   env: TA_POLICY=path to your ta-policy checkout (default: ../ta-policy)
set -euo pipefail
policy="${TA_POLICY:-$(dirname "$0")/../../ta-policy}"
[ -f "$policy/tools/repo_onboard.py" ] || { echo "set TA_POLICY to your ta-policy checkout" >&2; exit 2; }
exec python3 "$policy/tools/repo_onboard.py" --policy "$policy/deploy/broker.yaml" "$@"
