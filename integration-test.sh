#!/bin/bash
# Container smoke test used by release CI. Requires Docker.
set -euo pipefail

CONTAINER_NAME="${CONTAINER_NAME:-archery-integration}"
IMAGE="${IMAGE:-archerysec:ci}"

cleanup() {
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker build -t "$IMAGE" .

docker run -d --name "$CONTAINER_NAME" \
    -e DJANGO_SETTINGS_MODULE=archerysecurity.settings.base \
    -e DJANGO_SECRET_KEY=ci-only-secret-key-not-for-production \
    -e DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1 \
    -e SKIP_MIGRATIONS=1 \
    -p 18000:8000 \
    "$IMAGE" web

for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:18000/api/v1/ >/dev/null 2>&1; then
        echo "Container is healthy"
        exit 0
    fi
    sleep 2
done

echo "Container did not become healthy" >&2
docker logs "$CONTAINER_NAME" >&2 || true
exit 1
