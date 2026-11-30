#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}" SUITE_PORT="${SUITE_PORT:-18443}" OP_PORT="${OP_PORT:-19443}"
mkdir -p .data
openssl req -x509 -newkey rsa:2048 -nodes -keyout .data/op.key -out .data/op.crt -days 30 \
  -subj /CN=op.test -addext "subjectAltName=DNS:op.test" 2>/dev/null
for name in first second; do
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ".data/$name.key" -out ".data/$name.crt" -days 30 \
    -subj "/CN=$name" 2>/dev/null
done
chmod 644 .data/op.key
FAPI_KEYS=.data/fapi-keys.json bun run suite:keys
files=(-f suite/compose.yml)
services=(op nginx server mongodb)
case "${FEATURES:-}" in
  fapi-ciba-*)
    files+=(-f suite/mtls.yml)
    services+=(proxy)
    ;;
esac
docker compose "${files[@]}" up -d --force-recreate --quiet-pull --remove-orphans "${services[@]}"
