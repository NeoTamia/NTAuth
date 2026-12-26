#!/usr/bin/env bash
# Local watchdog drill (NTAUTH-143, docs/operations/alerts.md#veille-externe). Starts Prometheus and
# Alertmanager of compose.production.yaml, with deploy/smoke/compose.watchdog.yaml (a throwaway dead
# man's switch that records each ping), then:
#   1. waits for regular Watchdog pings and measures their interval;
#   2. stops Alertmanager: the pings must stop at once; restarts it: they must resume;
#   3. stops Prometheus: the pings must stop once Alertmanager lets the alert expire; restarts it.
# Prints the timeline and the ping times, then removes the project and its volumes. The images of
# the application are not needed: only the monitoring services and the sink start.
set -euo pipefail

project=${DRILL_PROJECT:-ntauth-watchdog}
quiet_seconds=${DRILL_QUIET_SECONDS:-240}
work=$(mktemp -d)
export SMOKE_SECRETS_DIR=$work/secrets NODE_EXPORTER_TEXTFILE_DIR=$work/textfile
export DRILL_WATCHDOG_PATH=/ping/$(openssl rand -hex 16)
export NTAUTH_DOMAIN=auth.$project.localhost CADDY_TLS=internal SMTP_HOST=mailpit SMTP_FROM=unused
export API_IMAGE_DIGEST=unused WEB_IMAGE_DIGEST=unused WORKER_IMAGE_DIGEST=unused
compose=(docker compose -p "$project" -f compose.production.yaml -f deploy/smoke/compose.smoke.yaml
  -f deploy/smoke/compose.watchdog.yaml)

cleanup() {
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

# Only Alertmanager's secrets matter here; the others exist because the Compose declares them.
umask 077
mkdir -p "$SMOKE_SECRETS_DIR"
for name in database_url redis_url postgres_password redis_password better_auth_secrets \
  data_encryption_keys smtp_password ntfy_token; do
  : > "$SMOKE_SECRETS_DIR/$name"
done
printf 'https://ntfy.invalid/ntauth-watchdog-drill' > "$SMOKE_SECRETS_DIR/ntfy_url"
printf 'http://watchdog-sink:8080%s' "$DRILL_WATCHDOG_PATH" > "$SMOKE_SECRETS_DIR/watchdog_url"
chmod 0644 "$SMOKE_SECRETS_DIR"/*
mkdir -m 0755 "$NODE_EXPORTER_TEXTFILE_DIR"

pings() {
  "${compose[@]}" exec -T watchdog-sink bun -e \
    'console.log((await (await fetch("http://localhost:8080/pings")).json()).join("\n"))' | sed '/^$/d'
}
count() { pings | wc -l | tr -d ' '; }
# wait_for_pings <count> <seconds>: until the sink has recorded at least <count> pings.
wait_for_pings() {
  local deadline=$((SECONDS + $2))
  while ((SECONDS < deadline)); do
    if (($(count) >= $1)); then log "pings: $(count)"; return 0; fi
    sleep 5
  done
  log "TIMEOUT waiting for $1 pings (got $(count))"
  return 1
}
# expect_quiet <seconds>: no new ping during that time.
expect_quiet() {
  local before after
  before=$(count)
  sleep "$1"
  after=$(count)
  if ((after != before)); then log "FAIL: $((after - before)) ping(s) while expected quiet"; return 1; fi
  log "no ping for $1 s (still $after)"
}
# wait_for_quiet <seconds> <timeout>: until no ping arrives for <seconds>.
wait_for_quiet() {
  local deadline=$((SECONDS + $2)) last
  last=$(count)
  while ((SECONDS < deadline)); do
    sleep "$1"
    if (($(count) == last)); then log "pings stopped (last at $(pings | tail -1))"; return 0; fi
    last=$(count)
  done
  log "TIMEOUT: pings did not stop"
  return 1
}

"${compose[@]}" up -d --wait --wait-timeout 120 watchdog-sink prometheus alertmanager
log "prometheus, alertmanager and the sink up"
wait_for_pings 4 600

"${compose[@]}" stop alertmanager >/dev/null
log "alertmanager stopped"
expect_quiet "$quiet_seconds"
"${compose[@]}" start alertmanager >/dev/null
log "alertmanager started"
wait_for_pings $(($(count) + 1)) 300

"${compose[@]}" stop prometheus >/dev/null
stopped_at=$(date -u +%H:%M:%S)
log "prometheus stopped"
wait_for_quiet 150 900
expect_quiet 60
"${compose[@]}" start prometheus >/dev/null
log "prometheus started"
wait_for_pings $(($(count) + 1)) 300

printf '\nPings received (UTC), Prometheus stopped at %s:\n' "$stopped_at"
pings
printf 'watchdog drill passed\n'
