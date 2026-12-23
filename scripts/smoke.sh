#!/usr/bin/env bash
# Smoke test for the docker compose demo: the dashboard proxies the API with its security
# headers, the simulator's attacks reach the worker, and alerts from known rules come out.
set -euo pipefail

BASE=${BASE:-http://localhost:8080}
PASSWORD=${ANALYST_PASSWORD:-sentinel-demo-2026}
DEADLINE=$((SECONDS + ${TIMEOUT:-180}))
fail() { echo "FAIL: $*"; exit 1; }

until curl -fsS "$BASE/api/v1/readyz" >/dev/null 2>&1; do
  ((SECONDS < DEADLINE)) || fail "the API never became ready"
  sleep 3
done
echo "API ready (PostgreSQL and Redis answer)"

headers=$(curl -fsSI "$BASE/")
for h in content-security-policy x-frame-options x-content-type-options strict-transport-security; do
  grep -qi "^$h:" <<<"$headers" || fail "dashboard response lacks $h"
done
docs=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/docs")
[[ "$docs" == 404 ]] || fail "API docs are reachable through the proxy ($docs)"
echo "security headers present, API docs hidden"

# `up -d` returns after the seed job finished, so the account exists: a 401 is a real
# failure (and retrying it would trip the account lockout).
login=$(curl -sS -H 'Content-Type: application/json' -w '\n%{http_code}' \
  -d "{\"email\":\"analyst@sentinel.local\",\"password\":\"$PASSWORD\"}" "$BASE/api/v1/auth/login")
[[ "${login##*$'\n'}" == 200 ]] || fail "login returned ${login##*$'\n'}"
token=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "${login%$'\n'*}")
echo "logged in through the dashboard proxy"

auth=(-H "Authorization: Bearer $token")
rules=$(curl -fsS "${auth[@]}" "$BASE/api/v1/rules" | python3 -c 'import json,sys; print(" ".join(r["id"] for r in json.load(sys.stdin)))')
while true; do
  ((SECONDS < DEADLINE)) || fail "no alerts were raised"
  found=$(curl -fsS "${auth[@]}" "$BASE/api/v1/alerts?limit=50" | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d["items"] if isinstance(d, dict) else d
print(" ".join(sorted({a["rule_id"] for a in items})))')
  if [[ -n "$found" ]]; then
    for id in $found; do
      [[ "$id" == ml-anomalous-behavior || " $rules " == *" $id "* ]] || fail "alert from unknown rule $id"
    done
    echo "alerts raised by: $found"
    exit 0
  fi
  sleep 5
done
