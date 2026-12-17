#!/usr/bin/env bash
# Smoke test for the docker compose demo: the dashboard proxies the API, the
# simulator's attacks reach the worker, and alerts come out the other end.
set -euo pipefail

BASE=${BASE:-http://localhost:8080}
PASSWORD=${ANALYST_PASSWORD:-sentinel-demo-2026}
DEADLINE=$((SECONDS + ${TIMEOUT:-180}))

until curl -fsS "$BASE/" >/dev/null 2>&1; do
  ((SECONDS < DEADLINE)) || { echo "dashboard never came up"; exit 1; }
  sleep 3
done

token=""
while [[ -z "$token" ]]; do
  ((SECONDS < DEADLINE)) || { echo "login never succeeded"; exit 1; }
  token=$(curl -fsS -H 'Content-Type: application/json' \
    -d "{\"email\":\"analyst@sentinel.local\",\"password\":\"$PASSWORD\"}" \
    "$BASE/api/v1/auth/login" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' 2>/dev/null || true)
  [[ -n "$token" ]] || sleep 3
done
echo "logged in through the dashboard proxy"

while true; do
  ((SECONDS < DEADLINE)) || { echo "no alerts were raised"; exit 1; }
  total=$(curl -fsS -H "Authorization: Bearer $token" "$BASE/api/v1/alerts?limit=50" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["total"] if isinstance(d, dict) else len(d))')
  if ((total > 0)); then
    echo "alerts raised: $total"
    exit 0
  fi
  sleep 5
done
