#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}" SUITE_PORT="${SUITE_PORT:-18443}" OP_PORT="${OP_PORT:-19443}"
mkdir -p .data
openssl req -x509 -newkey rsa:2048 -nodes -keyout .data/op.key -out .data/op.crt -days 30 \
  -subj /CN=op.test -addext "subjectAltName=DNS:op.test" 2>/dev/null
FAPI_KEYS=.data/fapi-keys.json bun run suite:keys
docker compose -f suite/compose.yml up -d --force-recreate --quiet-pull op nginx server mongodb
