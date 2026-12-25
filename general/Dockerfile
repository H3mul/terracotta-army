FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
# The same image runs two containers in the broker pod: `serve` (default, uid 1000 `tgd`) and the operator
# sshd (command: /usr/local/bin/tg-sshd, run as uid 1001 `tg`, the login operators ssh in as). Both are in group `tgadmin`, which owns
# the admin socket (0660). The sshd container mounts only the socket and the shared directory (audit
# file and operator keys, read-only), never the state or token volumes. openssh is present in both. git is for the gate
# entrypoint (`terracotta-general gate`: receive-pack and push on a disposable cache).
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 2000 tgadmin \
    && useradd --create-home --uid 1000 --gid tgadmin --shell /bin/sh tgd \
    && useradd --create-home --uid 1001 --gid tgadmin --shell /bin/sh tg \
    && mkdir -p /etc/terracotta /var/lib/terracotta-ssh /run/terracotta /run/sshd /var/lib/terracotta /var/lib/terracotta-shared /var/lib/terracotta-gate \
    && chown tgd:tgadmin /var/lib/terracotta /run/terracotta /var/lib/terracotta-shared /var/lib/terracotta-gate \
    && chmod 2770 /run/terracotta && chmod 2775 /var/lib/terracotta-shared \
    && chown tg /var/lib/terracotta-ssh
WORKDIR /app
# Dependencies come from uv.lock, by hash: what CI tested is what ships. They install before the version ARG, so a release
# build (which sets it) reuses this layer.
COPY general/pyproject.toml general/uv.lock ./
RUN --mount=type=bind,from=uv,source=/uv,target=/bin/uv \
    uv export -q --frozen --no-dev --no-emit-project -o /tmp/requirements.txt \
    && pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
ARG ENGINE_VERSION=0.0.0
ENV SETUPTOOLS_SCM_PRETEND_VERSION=${ENGINE_VERSION}
COPY general/ ./
RUN pip install --no-cache-dir --no-deps .
COPY general/ssh/sshd_config /etc/terracotta/sshd_config
COPY general/ssh/entrypoint.sh /usr/local/bin/tg-sshd
USER tgd
ENTRYPOINT ["terracotta-general"]
CMD ["serve"]
