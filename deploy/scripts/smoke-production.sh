#!/usr/bin/env bash
# Production smoke test (SEC-33): builds the three images, starts compose.production.yaml with the
# overrides of deploy/smoke/compose.smoke.yaml in the project `ntauth-smoke`, runs the operator
# commands of P1, checks the public routing through Caddy and the Prometheus targets, then removes the
# project and its volumes.
# Requires the shared Mailpit network (`docker network create mailpit` or its compose stack).
set -euo pipefail

project=${SMOKE_PROJECT:-ntauth-smoke}
domain=${SMOKE_DOMAIN:-auth.ntauth-smoke.localhost}
port=${SMOKE_HTTPS_PORT:-58443}
secrets=$(mktemp -d)
export SMOKE_SECRETS_DIR=$secrets
export NTAUTH_DOMAIN=$domain CADDY_TLS=internal PROXY_BIND=127.0.0.1 PROXY_HTTPS_PORT=$port PROXY_HTTP_PORT=${SMOKE_HTTP_PORT:-58480}
export SMTP_HOST=mailpit SMTP_PORT=1025 SMTP_FROM="NTAuth <no-reply@$domain>"
export API_IMAGE_DIGEST=unused WEB_IMAGE_DIGEST=unused WORKER_IMAGE_DIGEST=unused
compose=(docker compose -p "$project" -f compose.production.yaml -f deploy/smoke/compose.smoke.yaml)

cleanup() {
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$secrets"
}
trap cleanup EXIT

random() { openssl rand -base64 32 | tr -d '\n'; }
umask 077
postgres_password=$(openssl rand -hex 24)
redis_password=$(openssl rand -hex 24)
printf '%s' "$postgres_password" > "$secrets/postgres_password"
printf '%s' "$redis_password" > "$secrets/redis_password"
printf 'postgres://ntauth:%s@postgres:5432/ntauth' "$postgres_password" > "$secrets/database_url"
printf 'redis://:%s@redis:6379' "$redis_password" > "$secrets/redis_url"
printf '1:%s' "$(random)" > "$secrets/better_auth_secrets"
printf 'v1:%s' "$(random)" > "$secrets/data_encryption_keys"
printf '' > "$secrets/smtp_password"
printf 'https://ntfy.invalid/ntauth-smoke' > "$secrets/ntfy_url"
printf 'tk_smoke' > "$secrets/ntfy_token"
printf 'https://watchdog.invalid/ping/ntauth-smoke' > "$secrets/watchdog_url"
chmod 0644 "$secrets"/*
# Node exporter textfile directory (no backup metric here: NTAuthBackupMissing is not checked).
mkdir -m 0755 "$secrets/textfile"
export NODE_EXPORTER_TEXTFILE_DIR=$secrets/textfile

for target in api worker web; do
  docker build --quiet -f docker/Dockerfile --target "$target" -t "ntauth-$target:smoke" . >/dev/null
done
"${compose[@]}" up -d --wait --wait-timeout 240

admin_password=$(openssl rand -base64 24)
"${compose[@]}" exec -T -e "PW=$admin_password" api sh -c \
  'printf %s "$PW" > /tmp/admin-password && NTAUTH_BOOTSTRAP_ADMIN_EMAIL=admin@smoke.test NTAUTH_BOOTSTRAP_ADMIN_NAME=Admin NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE=/tmp/admin-password bun cli/bootstrap-admin.js; rm -f /tmp/admin-password'
"${compose[@]}" exec -T -e NTSCOUT_REDIRECT_URIS=https://ntscout.example.test/auth/callback \
  -e DATABASE_URL_FILE=/run/secrets/database_url api bun cli/seed-ntscout.js

curl_public() {
  curl --silent --show-error --insecure --resolve "$domain:$port:127.0.0.1" "$@"
}
failures=0
check() {
  local name=$1 expected=$2 actual=$3
  if [[ $actual == "$expected" ]]; then printf 'ok   %s\n' "$name"; else
    printf 'FAIL %s: expected %s, got %s\n' "$name" "$expected" "$actual"
    failures=$((failures + 1))
  fi
}

base="https://$domain:$port"
check "discovery 200" 200 "$(curl_public -o /dev/null -w '%{http_code}' "$base/.well-known/openid-configuration")"
check "discovery is JSON" application/json \
  "$(curl_public -o /dev/null -w '%{content_type}' "$base/.well-known/openid-configuration" | cut -d';' -f1)"
check "issuer is the public origin" "https://$domain/api/auth" \
  "$(curl_public "$base/.well-known/openid-configuration" | sed -E 's/.*"issuer":"([^"]+)".*/\1/')"
check "JWKS 200 with one key" 1 "$(curl_public "$base/api/auth/jwks" | grep -o '"kid"' | wc -l | tr -d ' ')"
check "/metrics refused" 404 "$(curl_public -o /dev/null -w '%{http_code}' "$base/metrics")"
check "/api/metrics refused" 404 "$(curl_public -o /dev/null -w '%{http_code}' "$base/api/metrics")"
check "/ready not public" 404 "$(curl_public -o /dev/null -w '%{http_code}' "$base/ready")"
check "/sign-in served by Nuxt" 200 "$(curl_public -o /dev/null -w '%{http_code}' "$base/sign-in")"
check "Nuxt HTML" text/html "$(curl_public -o /dev/null -w '%{content_type}' "$base/sign-in" | cut -d';' -f1)"
check "API problem without session" 401 "$(curl_public -o /dev/null -w '%{http_code}' "$base/api/v1/me")"
check "no Server header" 0 "$(curl_public -D - -o /dev/null "$base/sign-in" | grep -ci '^server:' || true)"
check "HSTS" 1 "$(curl_public -D - -o /dev/null "$base/sign-in" | grep -ci '^strict-transport-security:' || true)"
check "secure session cookie prefix" 1 "$(curl_public -D - -o /dev/null -H "origin: https://$domain" \
  -H 'content-type: application/json' --data "{\"email\":\"admin@smoke.test\",\"password\":\"$admin_password\"}" \
  "$base/api/auth/sign-in/email" | grep -ci '^set-cookie: __Secure-better-auth.session_token=.*HttpOnly' || true)"
# Prometheus scrapes the API, the worker and the node exporter on the internal network.
for _ in {1..20}; do
  targets_up=$("${compose[@]}" exec -T prometheus wget -qO- http://localhost:9090/api/v1/targets | grep -o '"health":"up"' | wc -l | tr -d ' ')
  [[ $targets_up == 3 ]] && break
  sleep 3
done
check "Prometheus targets up" 3 "$targets_up"
check "Alertmanager reachable from Prometheus" OK "$("${compose[@]}" exec -T prometheus wget -qO- http://alertmanager:9093/-/ready)"
check "worker ready" 200 "$("${compose[@]}" exec -T worker curl -s -o /dev/null -w '%{http_code}' http://localhost:8081/ready)"

if (( failures > 0 )); then
  "${compose[@]}" logs --tail=50 api proxy >&2
  exit 1
fi
printf 'production smoke passed\n'
