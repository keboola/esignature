#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .build
uv python install 3.14.7 --install-dir .build/runtime --no-bin
# Only server.py needs the HTTP stack and FastAPI's OpenTelemetry dependency.
uv export --quiet --locked --no-dev --no-emit-project \
    --prune fastapi --prune uvicorn --prune python-multipart -o .build/requirements.txt
uv pip sync --python .build/runtime/cpython-3.14.7-*/bin/python3.14 --target .build/packages --require-hashes .build/requirements.txt
