#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_API="https://127.0.0.1:${SUITE_PORT:-18443}" OP_URL="https://127.0.0.1:${OP_PORT:-19443}"
NAME="$1" bun tools/review.ts
