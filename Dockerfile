FROM python:slim AS build

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    HOME=/tmp

WORKDIR /app

# No lockfile: resolve latest dependencies at build time, then gate on tests.
COPY pyproject.toml ./
RUN uv sync

COPY server.py oauth_provider.py snapshot.py sync_worker.py anki_ops.py validators.py set_password.py ./
COPY tests ./tests
RUN .venv/bin/python -m pytest -q && uv sync --no-dev

FROM python:slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

WORKDIR /app

COPY --from=build /app/.venv /app/.venv
COPY server.py oauth_provider.py snapshot.py sync_worker.py anki_ops.py validators.py set_password.py ./

RUN mkdir -p /data/anki-sync /data/oauth /data/cache && \
    chown -R 1000:1000 /app /data

USER 1000:1000
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3)"]

CMD ["/app/.venv/bin/python", "/app/server.py"]
