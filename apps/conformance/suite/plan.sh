#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}"
export SUITE_API="https://127.0.0.1:${SUITE_PORT:-18443}"
PLAN="oidcc-$1-certification-test-plan" OUTPUT="../../conformance-results/$1.json" bun tools/suite.ts
