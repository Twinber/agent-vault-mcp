FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /app

RUN useradd --create-home --uid 10001 vault \
    && mkdir -p /data/db /data/assets /data/models \
    && chown -R vault:vault /data

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN uv sync --no-dev --no-editable --frozen \
    && chown -R vault:vault /app \
    && chmod -R a+rX /app

ENV PATH="/app/.venv/bin:$PATH" \
    AGENT_VAULT_DATA_DIR="/data" \
    AGENT_VAULT_HOST="0.0.0.0" \
    AGENT_VAULT_PORT="8765"

USER vault
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3)"

CMD ["agent-vault", "serve"]
