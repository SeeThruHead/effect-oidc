#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}" SUITE_PORT="${SUITE_PORT:-18443}" OP_PORT="${OP_PORT:-19443}"
docker compose -f suite/compose.yml logs --no-color op > .data/op.log || true
docker compose -f suite/compose.yml down --volumes --remove-orphans --timeout 5
