# syntax=docker/dockerfile:1.7

ARG PYTHON_IMAGE=python:3.12-slim-trixie
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS builder

COPY --from=uv /uv /usr/local/bin/uv

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --no-dev --frozen --no-install-project
COPY src ./src
RUN uv sync --no-dev --no-editable --frozen \
    && chmod -R a+rX /app/.venv /app/pyproject.toml /app/README.md /app/LICENSE

FROM ${PYTHON_IMAGE} AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 vault \
    && useradd --create-home --uid 10001 --gid 10001 vault \
    && mkdir -p /data/db /data/assets /data/models \
    && chown -R vault:vault /data

WORKDIR /app

COPY --from=builder --chown=vault:vault /app/.venv /app/.venv
COPY --from=builder --chown=vault:vault /app/pyproject.toml /app/README.md /app/LICENSE ./

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENT_VAULT_DATA_DIR="/data" \
    AGENT_VAULT_HOST="0.0.0.0" \
    AGENT_VAULT_PORT="8765"

USER vault
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; p=os.environ.get('AGENT_VAULT_PORT','8765'); urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=3)"

CMD ["agent-vault", "serve"]
