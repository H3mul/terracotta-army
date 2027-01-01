FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
# Slice 0 of the controller: reads the broker's pending-approval feed, posts cards to Mattermost.
# No inbound port, no GitHub credential. Config is TC_* environment (see outbox.Config).
RUN useradd --create-home --uid 1000 controller
WORKDIR /app
# Dependencies come from uv.lock, by hash: what CI tested is what ships.
COPY controller/pyproject.toml controller/uv.lock ./
RUN --mount=type=bind,from=uv,source=/uv,target=/bin/uv \
    uv export -q --frozen --no-dev --no-emit-project -o /tmp/requirements.txt \
    && pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY controller/ ./
RUN pip install --no-cache-dir --no-deps .
USER controller
ENTRYPOINT ["terracotta-controller"]
