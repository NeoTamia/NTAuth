#!/usr/bin/env bash
# Local alerting drill (NTAUTH-142, docs/operations/alerts.md#notifications). Builds the images,
# starts compose.production.yaml with deploy/smoke/compose.smoke.yaml and
# deploy/smoke/compose.alerting.yaml (a throwaway ntfy over HTTPS, throwaway CA), then simulates two
# outages and waits for each ntfy notification, firing then resolved:
#   1. API stopped (NTAuthApiDown) while the backup metric was never written (NTAuthBackupMissing);
#   2. API restarted and a fresh backup metric: both resolve;
#   3. backup metric 27 hours old (NTAuthBackupMissing again), then fresh: resolved.
# Prints the notifications received (no secret), then removes the project and its volumes. Requires
# the shared Mailpit network.
set -euo pipefail

project=${DRILL_PROJECT:-ntauth-alerting}
domain=${DRILL_DOMAIN:-auth.$project.localhost}
timeout=${DRILL_TIMEOUT_SECONDS:-900}
work=$(mktemp -d)
export SMOKE_SECRETS_DIR=$work/secrets DRILL_RULES_DIR=$work/rules DRILL_TLS_DIR=$work/tls
export NODE_EXPORTER_TEXTFILE_DIR=$work/textfile DRILL_NTFY_PORT=${DRILL_NTFY_PORT:-58885}
export NTAUTH_DOMAIN=$domain CADDY_TLS=internal PROXY_BIND=127.0.0.1
export PROXY_HTTPS_PORT=${DRILL_HTTPS_PORT:-58843} PROXY_HTTP_PORT=${DRILL_HTTP_PORT:-58880}
export SMTP_HOST=mailpit SMTP_PORT=1025 SMTP_FROM="NTAuth <no-reply@$domain>"
export API_IMAGE_DIGEST=unused WEB_IMAGE_DIGEST=unused WORKER_IMAGE_DIGEST=unused
compose=(docker compose -p "$project" -f compose.production.yaml -f deploy/smoke/compose.smoke.yaml
  -f deploy/smoke/compose.alerting.yaml)
# The reader (the "phone") polls the published port; Alertmanager posts to https://ntfy.
reader_base=https://127.0.0.1:$DRILL_NTFY_PORT
metrics_file=$NODE_EXPORTER_TEXTFILE_DIR/ntauth_backup.prom

cleanup() {
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

random() { openssl rand -base64 32 | tr -d '\n'; }
umask 077
mkdir -p "$SMOKE_SECRETS_DIR" "$DRILL_RULES_DIR"
postgres_password=$(openssl rand -hex 24)
redis_password=$(openssl rand -hex 24)
printf '%s' "$postgres_password" > "$SMOKE_SECRETS_DIR/postgres_password"
printf '%s' "$redis_password" > "$SMOKE_SECRETS_DIR/redis_password"
printf 'postgres://ntauth:%s@postgres:5432/ntauth' "$postgres_password" > "$SMOKE_SECRETS_DIR/database_url"
printf 'redis://:%s@redis:6379' "$redis_password" > "$SMOKE_SECRETS_DIR/redis_url"
printf '1:%s' "$(random)" > "$SMOKE_SECRETS_DIR/better_auth_secrets"
printf 'v1:%s' "$(random)" > "$SMOKE_SECRETS_DIR/data_encryption_keys"
printf '' > "$SMOKE_SECRETS_DIR/smtp_password"
: > "$SMOKE_SECRETS_DIR/ntfy_url"
: > "$SMOKE_SECRETS_DIR/ntfy_token"
printf 'https://watchdog.invalid/ping/ntauth-drill' > "$SMOKE_SECRETS_DIR/watchdog_url"
chmod 0644 "$SMOKE_SECRETS_DIR"/*
mkdir -m 0755 "$NODE_EXPORTER_TEXTFILE_DIR"
sed -E 's/^( +for: ).*/\11m/' deploy/observability/alerts.yml > "$DRILL_RULES_DIR/alerts.yml"
chmod 0755 "$DRILL_RULES_DIR" && chmod 0644 "$DRILL_RULES_DIR/alerts.yml"
mkdir -m 0755 "$DRILL_TLS_DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=ntauth-drill-ca \
  -keyout "$work/ca.key" -out "$DRILL_TLS_DIR/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=ntfy \
  -keyout "$DRILL_TLS_DIR/ntfy.key" -out "$work/ntfy.csr" 2>/dev/null
openssl x509 -req -in "$work/ntfy.csr" -CA "$DRILL_TLS_DIR/ca.crt" -CAkey "$work/ca.key" -days 1 \
  -extfile <(printf 'subjectAltName=DNS:ntfy,IP:127.0.0.1') -out "$DRILL_TLS_DIR/ntfy.crt" 2>/dev/null
chmod 0644 "$DRILL_TLS_DIR"/*

for target in api worker web; do
  docker build --quiet -f docker/Dockerfile --target "$target" -t "ntauth-$target:smoke" . >/dev/null
done

# ntfy first: a write-only account for Alertmanager and a read-only one for the "phone", on a
# random topic. The topic URL and the token become the ntfy_url and ntfy_token secrets.
"${compose[@]}" up -d --wait --wait-timeout 60 ntfy
topic=ntauth-drill-$(openssl rand -hex 8)
ntfy() { "${compose[@]}" exec -T -e "NTFY_PASSWORD=$(openssl rand -hex 16)" ntfy ntfy "$@"; }
ntfy user add alertmanager >/dev/null
ntfy user add phone >/dev/null
ntfy access alertmanager "$topic" write-only >/dev/null
ntfy access phone "$topic" read-only >/dev/null
token_of() { ntfy token add "$1" | grep -o 'tk_[A-Za-z0-9]*'; }
printf 'https://ntfy/%s' "$topic" > "$SMOKE_SECRETS_DIR/ntfy_url"
token_of alertmanager | tr -d '\n' > "$SMOKE_SECRETS_DIR/ntfy_token"
reader_token=$(token_of phone)

# Outage 1 starts before the stack: the backup metric does not exist.
"${compose[@]}" up -d --wait --wait-timeout 300
log "stack up, backup metric absent"
"${compose[@]}" stop api >/dev/null
log "api stopped"

messages() {
  curl --silent --show-error --cacert "$DRILL_TLS_DIR/ca.crt" -H "Authorization: Bearer $reader_token" \
    "$reader_base/$topic/json?poll=1&since=all"
}
# wait_for <title suffix> <count>: until <count> notifications whose title ends with the suffix.
wait_for() {
  local deadline=$((SECONDS + timeout)) count
  while ((SECONDS < deadline)); do
    count=$(messages | jq -s --arg t "$1" '[.[] | select(.event == "message" and ((.title // "") | endswith($t)))] | length')
    if ((count >= $2)); then log "received: $1 (#$2)"; return 0; fi
    sleep 5
  done
  log "TIMEOUT waiting for: $1 (#$2)"
  return 1
}
write_metric() {
  printf 'ntauth_backup_last_success_timestamp_seconds %s\n' "$1" > "$metrics_file.partial"
  chmod 0644 "$metrics_file.partial"
  mv -- "$metrics_file.partial" "$metrics_file"
}

wait_for "Alert: NTAuthApiDown" 1
wait_for "Alert: NTAuthBackupMissing" 1
"${compose[@]}" start api >/dev/null
write_metric "$(date -u +%s)"
log "api started, fresh backup metric"
wait_for "Resolved: NTAuthApiDown" 1
wait_for "Resolved: NTAuthBackupMissing" 1

write_metric $(($(date -u +%s) - 27 * 3600))
log "backup metric 27 hours old"
wait_for "Alert: NTAuthBackupMissing" 2
write_metric "$(date -u +%s)"
log "fresh backup metric"
wait_for "Resolved: NTAuthBackupMissing" 2

am_metrics=$("${compose[@]}" exec -T prometheus wget -qO- http://alertmanager:9093/metrics)
# Both webhook receivers count here: the watchdog one points to an unreachable URL in this drill.
printf '\nAlertmanager webhooks (ntfy and watchdog): %s notifications, %s failed\n' \
  "$(awk '/^alertmanager_notifications_total\{integration="webhook"/ {print $2}' <<<"$am_metrics")" \
  "$(awk '/^alertmanager_notifications_failed_total\{integration="webhook"/ {n += $2} END {print n}' <<<"$am_metrics")"
printf '\nNotifications received on the topic (UTC):\n\n'
messages | jq -r '(([(.time | todate[11:19]), "priority=\(.priority // 3)", "tags=\(.tags // [] | join(","))"] | join(" ")) + "\n" + .title + "\n" + .message + "\n")'
printf 'alerting drill passed\n'
