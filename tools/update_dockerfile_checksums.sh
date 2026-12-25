#!/usr/bin/env bash
# Recompute the *_SHA256 ARGs in workspace/Dockerfile from the *_VERSION ARGs (amd64 only, as the Dockerfile).
set -euo pipefail
f=${1:-workspace/Dockerfile}
arg() { sed -n "s/^ARG $1=//p" "$f"; }
set_sha() { # name url
  local sum; sum=$(curl -fsSL "$2" | sha256sum | cut -d' ' -f1)
  sed -i "s/^ARG $1_SHA256=.*/ARG $1_SHA256=$sum/" "$f"
}
n=$(arg NODE_VERSION); m=$(arg MISE_VERSION); c=$(arg CHEZMOI_VERSION)
set_sha NODE "https://nodejs.org/dist/v$n/node-v$n-linux-x64.tar.xz"
set_sha MISE "https://github.com/jdx/mise/releases/download/$m/mise-$m-linux-x64.tar.gz"
set_sha CHEZMOI "https://github.com/twpayne/chezmoi/releases/download/v$c/chezmoi_${c}_linux_amd64.tar.gz"
