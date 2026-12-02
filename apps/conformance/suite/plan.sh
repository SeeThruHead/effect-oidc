#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}"
export OP_URL="https://127.0.0.1:${OP_PORT:-19443}"
export SUITE_API="https://127.0.0.1:${SUITE_PORT:-18443}"
export FAPI_KEYS=.data/fapi-keys.json
COMMIT="$(git rev-parse HEAD)"
git diff --quiet HEAD -- ../../packages ../../apps ../../bun.lock || COMMIT="$COMMIT-dirty"
export COMMIT
if [ -n "${GITHUB_RUN_ID:-}" ]; then
  export RUN="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
fi
case "$1" in
  fapi2-*) plan="$1-final-test-plan" ;;
  fapi-ciba-*) plan="fapi-ciba-id1-test-plan" ;;
  basic-themed) plan="oidcc-basic-certification-test-plan" ;;
  *) plan="oidcc-$1-certification-test-plan" ;;
esac
CIBA_MODE="${1#fapi-ciba-}" PLAN="$plan" OUTPUT="../../conformance-results/$1.json" bun tools/suite.ts
