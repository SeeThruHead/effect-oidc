#!/usr/bin/env bash
set -euo pipefail

image="$1"
config="$(mktemp -d)"
name="effect-oidc-boot-$$"

trap 'docker rm -f "$name" "$name-db" > /dev/null 2>&1; docker network rm "$name" > /dev/null 2>&1' EXIT
docker run --rm "$image" wrapping-key > "$config/wrapping-key"
chmod 755 "$config"
chmod 644 "$config/wrapping-key"
docker network create "$name" > /dev/null

health() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://$address/healthz" || true
}

until_health() {
  local tries=0
  until [ "$(health)" = "$1" ]; do
    tries=$((tries + 1))
    if [ "$tries" -gt 90 ]; then
      echo "not $1 but $(health): $2" >&2
      docker logs "$name" 2>&1 | tail -20 >&2
      exit 1
    fi
    sleep 1
  done
  echo "$1: $2"
}

docker run -d --name "$name" --network "$name" -v "$config:/config:ro" -p 127.0.0.1::8080 \
  -e OIDC_ISSUER=https://id.example -e OIDC_TRUSTED_PROXIES=1 \
  -e "OIDC_DATABASE_URL=postgres://postgres:postgres@$name-db/postgres" "$image" > /dev/null
address="$(docker port "$name" 8080/tcp)"
until_health 503 "its store is not there yet"
docker run -d --name "$name-db" --network "$name" -e POSTGRES_PASSWORD=postgres postgres:18 > /dev/null
until_health 200 "its store came"
curl -fsS --max-time 10 "http://$address/.well-known/openid-configuration" > /dev/null
docker stop -t 2 "$name-db" > /dev/null
until_health 503 "its store went away"
docker start "$name-db" > /dev/null
until_health 200 "its store came back"
test "$(docker inspect -f '{{.RestartCount}} {{.State.Running}}' "$name")" = "0 true"

if docker run --rm -v "$config:/config:ro" -e OIDC_ISSUER=http://id.example "$image" > /dev/null 2>&1; then
  echo "it started on an issuer without https" >&2
  exit 1
fi
