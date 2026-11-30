#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
trap 'docker compose -f proxies/compose.yml down --timeout 2 > /dev/null 2>&1' EXIT
proxies/certificates.sh
docker compose -f proxies/compose.yml up -d --force-recreate --quiet-pull
bun tools/proxies.ts
