#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
BUILD_IMAGES="${BUILD_IMAGES:-0}"

if ! command -v docker >/dev/null 2>&1; then
  echo "warning: Docker was not found on PATH. Static scanning will work, but dynamic sandbox runs require Docker." >&2
fi

if [ ! -d ".venv" ]; then
  "$PYTHON" -m venv .venv
fi

".venv/bin/python" -m pip install --upgrade pip
".venv/bin/python" -m pip install -r requirements.txt

if [ "$BUILD_IMAGES" = "1" ]; then
  docker build -t aegisagent-python:3.12-bookworm docker/images/python
  docker build -t aegisagent-node:22-bookworm docker/images/node
  docker build --build-arg GO_VERSION=1.24 -t aegisagent-go:1.24-bookworm docker/images/go
  docker build --build-arg GO_VERSION=1.25 -t aegisagent-go:1.25-bookworm docker/images/go
  docker build -t aegisagent-rust:1-bookworm docker/images/rust
  docker build -t aegisagent-java:21-bookworm docker/images/java
  docker build -t aegisagent-universal:linux docker/images/universal
fi

cat <<'MSG'

AegisAgent setup complete.
Start the server with:
  .venv/bin/python -m agent_sandbox
Then open http://127.0.0.1:8000
MSG