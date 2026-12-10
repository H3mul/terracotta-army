#!/bin/sh
# Render docs/policy/ from schema/*.json (ta-policy-tree 3.4): the generated key reference. CI regenerates it and diffs.
#   tools/gen_docs.sh [OUT [SCHEMA_DIR]]      defaults: docs/policy, schema      needs json-schema-for-humans 1.5.1 (CI installs it)
set -eu
out="${1:-docs/policy}"
schema="${2:-$(cd "$(dirname "$0")/.." && pwd)/schema}"
mkdir -p "$out"
for k in git-broker git-repo workspace-tool; do
  generate-schema-doc --config template_name=md --config with_footer=false "$schema/$k.schema.json" "$out/$k.md" >/dev/null
done
