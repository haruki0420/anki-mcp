#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[1/3] Upgrading anki dependency in uv.lock..."
uv lock --upgrade-package anki
uv sync --frozen --dev

echo "[2/3] Running pytest..."
uv run pytest -v

echo "[3/3] Rebuilding and restarting Docker container..."
docker compose up -d --build
docker compose ps
