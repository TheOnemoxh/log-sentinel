#!/usr/bin/env bash
# Runs on the VM from /opt/log-sentinel after the workflow copies the code there.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -f .env ]]; then
  # First deploy: generate secrets once; they never leave the VM.
  umask 077
  {
    echo "SENTINEL_ENVIRONMENT=production"
    echo "SENTINEL_JWT_SECRET=$(openssl rand -hex 32)"
    echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
    echo "ADMIN_PASSWORD=$(openssl rand -hex 16)"
    echo "ANALYST_PASSWORD=$(openssl rand -hex 16)"
    echo "VIEWER_PASSWORD=sentinel-demo-2026"
    echo "SENTINEL_WEBHOOK_URLS=[]"
  } > .env
fi

compose=(docker compose -p log-sentinel -f docker-compose.yml -f deploy/compose.demo.yml --profile demo)
"${compose[@]}" up -d --build --remove-orphans
docker image prune -f > /dev/null
"${compose[@]}" ps
