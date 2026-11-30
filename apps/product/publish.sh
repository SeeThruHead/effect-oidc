#!/usr/bin/env bash
set -euo pipefail
: "${REGISTRY_TOKEN:?}" "${GITHUB_SHA:?}"

image="gitea.sthloc.vip/sth/effect-oidc-product"
DOCKER_CONFIG="$(mktemp -d)"
export DOCKER_CONFIG
trap 'docker logout gitea.sthloc.vip > /dev/null' EXIT

printf '%s' "$REGISTRY_TOKEN" | docker login gitea.sthloc.vip -u sth --password-stdin
docker build -q --platform linux/amd64 --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  -f apps/product/Dockerfile -t "$image:$GITHUB_SHA" -t "$image:latest" .
bash apps/product/smoke.sh "$image:$GITHUB_SHA"
docker push -q "$image:$GITHUB_SHA"
docker push -q "$image:latest"
docker inspect --format '{{index .RepoDigests 0}}' "$image:$GITHUB_SHA"
