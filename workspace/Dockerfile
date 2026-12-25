# Workspace image. Build from the repo root: docker build -f workspace/Dockerfile .
# Everything external is pinned: base by digest, node and mise by checksum, npm tools by lockfile.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS base
# renovate: datasource=node-version depName=node versioning=node
ARG NODE_VERSION=26.15.1
ARG NODE_SHA256=382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae
# renovate: datasource=github-releases depName=jdx/mise
ARG MISE_VERSION=v2026.12.15
ARG MISE_SHA256=9dc994017cf6af3c8f73cd9ab06539bc76282561259d6b34af4577e36a08eaec
# renovate: datasource=github-releases depName=twpayne/chezmoi extractVersion=^v(?<version>.*)$
ARG CHEZMOI_VERSION=2.75.0
ARG CHEZMOI_SHA256=b98d9f3b398399417924a8f999b36a3bad6f970d0758897f7299abf437e18f84
# amd64 only for now (the homelab nodes); add the arm64 checksums to build for arm.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates python3 curl openssh-server openssh-client tini tmux xz-utils jq libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/node.tar.xz https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
    && curl -fsSL -o /tmp/mise.tar.gz https://github.com/jdx/mise/releases/download/${MISE_VERSION}/mise-${MISE_VERSION}-linux-x64.tar.gz \
    && echo "${MISE_SHA256}  /tmp/mise.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/mise.tar.gz -C /usr/local --strip-components=1 \
    && curl -fsSL -o /tmp/chezmoi.tar.gz https://github.com/twpayne/chezmoi/releases/download/v${CHEZMOI_VERSION}/chezmoi_${CHEZMOI_VERSION}_linux_amd64.tar.gz \
    && echo "${CHEZMOI_SHA256}  /tmp/chezmoi.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/chezmoi.tar.gz -C /usr/local/bin chezmoi \
    && rm /tmp/node.tar.xz /tmp/mise.tar.gz /tmp/chezmoi.tar.gz \
    && useradd --create-home --uid 1000 --shell /bin/bash agent \
    # sshd (not root) hands a login pty to group `tty` and aborts the session if it cannot chown it; under
    # gVisor the pty is already agent:agent. With no `tty` group sshd keeps the user's own group instead.
    && groupdel tty \
    && mkdir -p /workspace/dev /workspace/openspec /run/sshd /etc/terracotta-workspace \
    && chown -R agent /workspace

# Native modules (node-pty) need a compiler; it stays in this stage and out of the final image.
FROM base AS tools
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
COPY workspace/tools/ /opt/tools/
# No GPU in the workspace: skip onnxruntime's CUDA download (it 404s and is unwanted anyway).
ENV ONNXRUNTIME_NODE_INSTALL_CUDA=skip
RUN cd /opt/tools && npm ci --allow-git=root --no-audit --no-fund \
    # npm installs the musl builds too; this image is glibc, so they are dead weight (~1 GB).
    && find node_modules -maxdepth 2 -type d -name '*-musl' -prune -exec rm -rf {} +

FROM base
COPY --from=tools /opt/tools /opt/tools
# `claude` is not linked here: workspace/bin/claude is the launcher that adds the credential
RUN for b in opencode happier paseo claude-mem mem-sync bun openspec; do ln -s /opt/tools/node_modules/.bin/$b /usr/local/bin/$b; done \
    # mem-sync needs better-sqlite3, an optional dependency: npm drops it without an error when it does not build for this node
    && node -e "new (require('/opt/tools/node_modules/better-sqlite3'))(':memory:')" \
    && /opt/tools/node_modules/.bin/claude --version && opencode --version && happier --version && paseo --version && bun --version && openspec --version && mem-sync --version && mise --version && chezmoi --version

COPY workspace/bin/ /usr/local/bin/
COPY workspace/AGENTS.md /etc/terracotta-workspace/AGENTS.md
# Guard shims come first on PATH, then the mise shims (project tools), then the system.
RUN mkdir -p /usr/local/lib/ws-guard \
    && for n in apt apt-get dpkg sudo pip pip3 npm; do ln -s /usr/local/bin/ws-guard /usr/local/lib/ws-guard/$n; done
ENV PATH=/usr/local/lib/ws-guard:/home/agent/.local/share/mise/shims:$PATH
COPY workspace/etc/gitconfig /etc/gitconfig
COPY workspace/etc/mise.toml /etc/mise/config.toml
COPY workspace/etc/hooks/ /etc/terracotta-workspace/hooks/
COPY workspace/ssh/sshd_config /etc/terracotta-workspace/sshd_config
COPY contract/VERSION /usr/local/share/terracotta/CONTRACT_VERSION
# Never prompt: a denial must end in the broker's hint, not a password prompt.
ENV GIT_TERMINAL_PROMPT=0
USER agent
WORKDIR /workspace
EXPOSE 2222
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s CMD ["ws-supervisor", "--health"]
ENTRYPOINT ["tini", "--", "ws-supervisor"]
