# Release process

One tag releases both images.

1. Make sure `main` is green: unit tests, mypy, hygiene, and the Compose integration suite
   (`uv run --project general pytest tests/integration -v` locally; the same job runs in CI).
2. If the sandbox-to-broker API changed, bump `contract/VERSION`, `CONTRACT_VERSION` in
   `general/src/terracotta_general/__init__.py`, and `info.version` in `contract/openapi.yaml`
   together (`tests/hygiene` fails if they disagree). A bump is a breaking change for old workspaces:
   the broker answers 426 to callers below its minimum.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. The `images` job waits on the `release` environment: press **Review deployments** (Actions, the run) as the
   reviewer. A tag pushed by anyone else, the agent included, stays pending and publishes nothing.
   One-time setup: create the environment with you as reviewer, "Prevent self-review" off, deployment tags
   limited to `v*`. A tag on a commit from before the gate existed runs that commit's own workflow, with no gate;
   that is why step 6 pins by digest and checks the release notes before anything is deployed.
5. CI builds `terracotta-general` and `terracotta-workspace` from the same commit, pushes both to
   `ghcr.io/<owner>/` with that tag, signs each by digest with cosign (keyless), and creates a GitHub
   release whose notes carry a digests table and the contract version.
6. In the deployment repo, pin both images by the digests from that table, not by tag.

## Dependency releases

Renovate groups patch, minor and digest updates in one PR (`renovate/routine`). `dependency-automerge` turns on auto-merge for it
while its diff is only version bumps, and turns auto-merge off on every other PR. Majors and 0.x minors are merged by hand.
When `ci` is green on main and only dependency bumps were merged since the last tag, `dependency-tag` tags the next patch
version. Anything else on main since that tag means no tag: release by hand, as above. The checks are in
`tools/dependency_release.py`. Step 4 does not change: a human approves every release. `RENOVATE_TOKEN` must not have write access to
Actions or Deployments: it acts as the reviewer, so it could approve its own release.

## Before the first release

- The workflow has not run on GitHub yet; expect to fix small things on the first tag (the cosign step,
  release permissions, GHCR package visibility).
- Pin the workspace base image and the tool versions again if they are stale (`workspace/Dockerfile`
  and `workspace/tools/package.json`; regenerate the lockfile in a container, not on the host).
- The workspace image is about 2.9 GB (the agents' native binaries) and amd64 only.
