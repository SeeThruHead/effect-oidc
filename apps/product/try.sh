#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

port="${PORT:-8080}"
issuer="http://localhost:$port"
image=effect-oidc-product:try
name=effect-oidc-try

docker build -q -f apps/product/Dockerfile -t "$image" . > /dev/null
config="$(mktemp -d)"
docker run --rm "$image" wrapping-key > "$config/wrapping-key"
chmod 755 "$config"
chmod 644 "$config/wrapping-key"
trap 'docker rm -f "$name" > /dev/null' EXIT
docker run -d --name "$name" -v "$config:/config:ro" -e "OIDC_ISSUER=$issuer" -p "127.0.0.1:$port:8080" "$image" > /dev/null
curl -fsS --retry 20 --retry-connrefused --retry-all-errors --retry-delay 1 --max-time 10 -o /dev/null "$issuer/healthz" 2> /dev/null
echo "Make a passkey for the first admin at $(docker cp "$name:/data/setup-link" - | tar -xO)"
echo "Discovery is at $issuer/.well-known/openid-configuration"
echo "Ctrl-C stops it and forgets everything."
docker logs -f --since 0s "$name"
