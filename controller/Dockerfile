FROM python:3.12-slim
# Slice 0 of the controller: reads the broker's pending-approval feed, posts cards to Mattermost.
# No inbound port, no GitHub credential. Config is TC_* environment (see outbox.Config).
RUN useradd --create-home --uid 1000 controller
WORKDIR /app
COPY controller/ ./
RUN pip install --no-cache-dir .
USER controller
ENTRYPOINT ["terracotta-controller"]
