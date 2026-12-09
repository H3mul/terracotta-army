#!/usr/bin/env bash
# Repo-onboard repos for agent pushes through the git gate. Thin wrapper: the one onboarding path is
# ta-policy/tools/repo_onboard.py, run here with your own `gh` login (ta-v1-scope-reset A14).
# The broker never sees your token and never writes policy PRs.
#
#   scripts/repo-onboard.sh OWNER/REPO... [--apply] [--pr]      (the tool's flags: --help; it writes a GitRepo document, no rulesets)
#   env: TA_POLICY=path to your ta-policy checkout (default: ../ta-policy)
# The tool reads the policy tree with the engine pinned by the checkout's ENGINE_REF, so it judges files as CI and the broker do.
set -euo pipefail
policy="${TA_POLICY:-$(dirname "$0")/../../ta-policy}"
[ -f "$policy/tools/repo_onboard.py" ] || { echo "set TA_POLICY to your ta-policy checkout" >&2; exit 2; }
ref="$(cat "$policy/ENGINE_REF")"
exec uv run --no-project --with "terracotta-general @ git+https://github.com/H3mul/terracotta-army@${ref}#subdirectory=general" \
  python3 "$policy/tools/repo_onboard.py" --policy "$policy/policy" "$@"
