#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .build
uv python install 3.14.7 --install-dir .build/runtime --no-bin
uv export --locked --no-dev --no-emit-project -o .build/requirements.txt
uv pip install --python .build/runtime/cpython-3.14.7-*/bin/python3.14 --target .build/packages --require-hashes -r .build/requirements.txt
