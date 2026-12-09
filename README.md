# terracotta-army

A self-hosted, Kubernetes-backed remote workspace for CLI coding agents, with an
external access broker so the agent sandbox never holds GitHub write credentials.

| Directory | What |
|---|---|
| `general/` | `terracotta-general`: the access broker and the git gate (Python). One entrypoint of the same name: `serve` runs the daemon, `gate` the git gate, other subcommands are the operator CLI. |
| `workspace/` | `terracotta-workspace`: the sandbox image (sshd, agent CLIs, credential helper). |
| `contract/` | The versioned sandbox-to-broker API. |
| `tests/integration/` | Docker Compose scenarios that run both images against a stub GitHub API and TokenReview (no Kubernetes needed). |
| `tests/hygiene/` | Checks that nothing secret or environment-specific is tracked, and the contract version agrees. |
| `docs/` | [What the broker is and how it works](docs/general.md), the operator [runbook](docs/runbook.md) and the release process. |
| `examples/flux/` | Reference manifests. Not a chart; copy and adapt. |

Both images are built here and released under one tag. Runs on
[kubernetes-sigs/agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox).

Status: read and write paths both work end to end in the Compose harness (one-repo read tokens minted per request for
members of the `ta-policy` tree, pushes only through the git gate, PR notices, emergency stop, audit chain, operator SSH,
workspace image with git helper). Policy is `GitBroker` and `GitRepo` documents: a repo with no document is denied. Not yet deployed anywhere; the cluster
manifests live in the operator's Flux repo.

No secrets, hostnames, App ids or personal identifiers belong in this repository.
License: MIT.
