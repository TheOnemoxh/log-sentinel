#!/usr/bin/env bash
# Runs on the VM from /opt/log-sentinel after the workflow copies the code there.
# Builds the new version, starts it, and rolls back to the previous images if it is not ready.
set -euo pipefail
cd "$(dirname "$0")/.."

umask 077
touch .env
# Secrets are generated on the VM the first time they are needed and never leave it.
add_secret() {
  grep -q "^$1=" .env || echo "$1=$2" >> .env
}
add_secret SENTINEL_ENVIRONMENT production
add_secret SENTINEL_JWT_SECRET "$(openssl rand -hex 32)"
add_secret POSTGRES_PASSWORD "$(openssl rand -hex 24)"
add_secret REDIS_PASSWORD "$(openssl rand -hex 24)"
add_secret ADMIN_PASSWORD "$(openssl rand -hex 16)"
add_secret ANALYST_PASSWORD "$(openssl rand -hex 16)"
add_secret VIEWER_PASSWORD sentinel-demo-2026
add_secret SENTINEL_WEBHOOK_URLS '[]'
add_secret SENTINEL_PUBLIC_URL https://sentinel.157-137-213-33.sslip.io

compose=(docker compose -p log-sentinel -f docker-compose.yml -f deploy/compose.demo.yml --profile demo)
images=(log-sentinel-backend log-sentinel-dashboard)

# Keep the running version so a bad deploy can be undone without rebuilding.
for image in "${images[@]}"; do
  if docker image inspect "$image:latest" > /dev/null 2>&1; then
    docker tag "$image:latest" "$image:previous"
  fi
done

"${compose[@]}" build
# Containers no longer run as root: hand the shared volume (agent key) to the service user.
if docker volume inspect log-sentinel_shared > /dev/null 2>&1; then
  docker run --rm -u 0 -v log-sentinel_shared:/shared --entrypoint chown \
    log-sentinel-backend:latest -R 10001:10001 /shared
fi
"${compose[@]}" up -d --remove-orphans

ready() {
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8090/api/v1/readyz > /dev/null; then return 0; fi
    sleep 4
  done
  return 1
}

if ready; then
  echo "new version is ready"
  docker image prune -f > /dev/null
  "${compose[@]}" ps
  exit 0
fi

echo "new version did not become ready; rolling back" >&2
"${compose[@]}" logs --tail 100 api worker >&2 || true
for image in "${images[@]}"; do
  if docker image inspect "$image:previous" > /dev/null 2>&1; then
    docker tag "$image:previous" "$image:latest"
  fi
done
"${compose[@]}" up -d --remove-orphans
exit 1
