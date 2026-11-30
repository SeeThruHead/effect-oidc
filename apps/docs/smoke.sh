#!/usr/bin/env bash
set -euo pipefail

image="$1"
name="effect-oidc-docs-smoke-$$"

trap 'docker rm -f "$name" > /dev/null' EXIT
docker run -d --name "$name" --read-only --cap-drop ALL -p 127.0.0.1::8080 "$image" > /dev/null
address="$(docker port "$name" 8080/tcp)"
curl -fsS --retry 20 --retry-connrefused --retry-all-errors --retry-delay 1 --max-time 10 "http://$address/healthz"
for page in "" guide.html security.html packages.html conformance.html examples.html; do
  body="$(curl -fsS --max-time 10 "http://$address/$page")"
  [[ "$body" == *"<h1"* ]]
done
if curl -fsS --max-time 10 "http://$address/../etc/passwd" --path-as-is > /dev/null; then exit 1; fi
test "$(docker inspect --format '{{.Config.User}}' "$image")" != root
test -n "$(docker inspect --format '{{.Config.User}}' "$image")"
