#!/usr/bin/env bash
set -euo pipefail

image="$1"
config="$(mktemp -d)"
name="effect-oidc-product-smoke-$$"
binary=/usr/local/bin/effect-oidc-product

docker run --rm "$image" wrapping-key > "$config/wrapping-key"
chmod 755 "$config"
chmod 644 "$config/wrapping-key"
trap 'docker rm -f "$name" > /dev/null' EXIT
docker run -d --name "$name" -v "$config:/config:ro" -e OIDC_ISSUER=https://id.example -p 127.0.0.1::8080 "$image" > /dev/null
address="$(docker port "$name" 8080/tcp)"
curl -fsS --retry 20 --retry-connrefused --retry-all-errors --retry-delay 1 --max-time 10 "http://$address/healthz"
curl -fsS --max-time 10 "http://$address/.well-known/openid-configuration" > /dev/null
docker cp "$name:/data/setup-link" - | tar -xO | grep '^https://id.example/link/' > /dev/null || { docker logs "$name"; exit 1; }
docker exec "$name" "$binary" backup /data/backup
docker exec -e OIDC_DATABASE_URL=sqlite:/data/restored.db "$name" "$binary" restore /data/backup
if docker exec "$name" "$binary" restore /data/backup; then exit 1; fi
