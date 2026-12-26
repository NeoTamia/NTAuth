#!/usr/bin/env bash
# Deploys the digests of deploy/production.env (NTAUTH-110, deploy/README.md): preflight, dated copy
# of the environment file (the rollback is the previous digests), database backup before an API that
# could migrate starts, pull, `up --wait`, then the post-deployment checks. On failure, prints the
# exact rollback command. Migrations run when the API starts (docs/operations/migrations.md).
#
# Usage: CONFIRM_DEPLOY=yes BACKUP_GPG_RECIPIENT=<key id> deploy/scripts/deploy.sh
# Environment, besides those of preflight.sh and backup-postgres.sh:
#   RELEASE_DIR          deploy/releases: copies of the environment file and their history
#   DEPLOY_WAIT_TIMEOUT  240 seconds for `up --wait`
#   DEPLOY_RESOLVE       address the public domain resolves to for the checks (e.g. 127.0.0.1)
set -euo pipefail

if [[ ${CONFIRM_DEPLOY:-} != yes ]]; then
  printf 'set CONFIRM_DEPLOY=yes after reading deploy/README.md and docs/operations/migrations.md\n' >&2
  exit 2
fi

scripts=$(dirname -- "${BASH_SOURCE[0]}")
# shellcheck source=deploy/scripts/lib/checks.sh
source "$scripts/lib/checks.sh"

environment_file=${ENVIRONMENT_FILE:-deploy/production.env}
export ENVIRONMENT_FILE=$environment_file
export COMPOSE_FILE=${COMPOSE_FILE:-compose.production.yaml}
release_dir=${RELEASE_DIR:-deploy/releases}
wait_timeout=${DEPLOY_WAIT_TIMEOUT:-240}
history="$release_dir/history"
compose=(docker compose --env-file "$environment_file")

env_value() { sed -n "s/^[[:space:]]*$1=//p" "$2" | tail -n 1 | tr -d "\"'"; }
# The lines that choose the images: two releases with the same ones deploy the same code.
images_of() { grep -E '^[[:space:]]*(IMAGE_REGISTRY|API_IMAGE_DIGEST|WORKER_IMAGE_DIGEST|WEB_IMAGE_DIGEST)=' "$1" | sort; }

now_ms() { date +%s%3N; }
started=$(now_ms)
step_started=$started
step() {
  local now
  now=$(now_ms)
  printf 'step %-12s %6d ms\n' "$1" $((now - step_started))
  step_started=$now
}

psql_value() {
  "${compose[@]}" exec -T postgres psql --username ntauth --dbname ntauth --no-psqlrc -v ON_ERROR_STOP=1 -Atc "$1"
}
# Last applied migration, or `none` on an empty database.
schema_version() {
  local exists
  exists=$(psql_value "select to_regclass('drizzle.__drizzle_migrations') is not null") || return 1
  if [[ $exists == t ]]; then
    psql_value "select coalesce(max(name), 'none') from drizzle.__drizzle_migrations"
  else
    printf 'none\n'
  fi
}

"$scripts/preflight.sh"
step preflight

# The previous successful release with other images: what a rollback deploys again.
previous=
if [[ -f $history ]]; then
  current_images=$(images_of "$environment_file")
  while read -r _ file status _; do
    if [[ $status == ok && -f $release_dir/$file && $(images_of "$release_dir/$file") != "$current_images" ]]; then
      previous=$release_dir/$file
      break
    fi
  done < <(tac -- "$history")
fi

# Every override this run used, so the printed command deploys the same way.
replay=
for variable in ENVIRONMENT_FILE COMPOSE_FILE COMPOSE_PROJECT_NAME SECRETS_DIR RELEASE_DIR BACKUP_DIR \
  BACKUP_GPG_RECIPIENT DEPLOY_RESOLVE PREFLIGHT_SKIP_SIGNATURES; do
  [[ -n ${!variable:-} ]] && replay+="$variable=${!variable@Q} "
done
rollback_hint() {
  if [[ -n $previous ]]; then
    printf 'rollback to the previous digests (no down.sql, docs/operations/migrations.md):\n' >&2
    printf '  cp -- %q %q && CONFIRM_DEPLOY=yes %s%q\n' "$previous" "$environment_file" "$replay" "$0" >&2
  else
    printf 'no previous release in %s: stop the stack (%s stop api worker web) and see docs/operations/migrations.md\n' \
      "$history" "${compose[*]}" >&2
  fi
}

umask 077
mkdir -p -- "$release_dir"
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
# One copy per run, even for two runs in the same second (a quick rollback after a failure).
while [[ -e $release_dir/production-$timestamp.env ]]; do
  sleep 1
  timestamp=$(date -u +%Y%m%dT%H%M%SZ)
done
release="production-$timestamp.env"
cp -- "$environment_file" "$release_dir/$release"
chmod 0600 "$release_dir/$release"
record() {
  printf '%s %s %s api=%s schema=%s\n' "$timestamp" "$release" "$1" \
    "$(env_value API_IMAGE_DIGEST "$environment_file")" "${schema_after:-unknown}" >> "$history"
  chmod 0600 "$history"
}
failed() {
  printf 'deployment failed: %s\n' "$1" >&2
  record failed
  rollback_hint
  exit 1
}

"${compose[@]}" pull --quiet || failed 'pull'
step pull

# PostgreSQL and Redis first: they never migrate, and the backup needs the database.
"${compose[@]}" up -d --wait --wait-timeout "$wait_timeout" postgres redis || failed 'database start'
step database
schema_before=$(schema_version) || failed 'reading the migrations table'
first_deployment=no
if [[ $schema_before == none ]]; then
  first_deployment=yes
  printf 'first deployment: empty database, no backup\n'
else
  # Before any API start: the API applies its pending migrations as it starts.
  backup=$("$scripts/backup-postgres.sh") || failed 'backup before migration'
  printf 'backup %s\n' "$backup"
fi
printf 'schema before: %s\n' "$schema_before"
step backup

"${compose[@]}" up -d --wait --wait-timeout "$wait_timeout" || failed "up --wait (see ${compose[*]} logs api)"
step up
schema_after=$(schema_version) || schema_after=unknown
printf 'schema after:  %s\n' "$schema_after"

# --- Post-deployment checks -------------------------------------------------------------------
domain=$(env_value NTAUTH_DOMAIN "$environment_file")
port=$(env_value PROXY_HTTPS_PORT "$environment_file")
port=${port:-${PROXY_HTTPS_PORT:-443}}
curl_options=(--silent --show-error --max-time 10)
[[ -n ${DEPLOY_RESOLVE:-} ]] && curl_options+=(--resolve "$domain:$port:$DEPLOY_RESOLVE")
# Caddy's local CA exists only outside production (preflight refuses it there).
[[ $(env_value CADDY_TLS "$environment_file") == internal ]] && curl_options+=(--insecure)
curl_public() { curl "${curl_options[@]}" "$@"; }
base="https://$domain"
[[ $port == 443 ]] || base+=":$port"

# Caddy may still be getting its certificate on a first deployment.
for _ in {1..30}; do
  [[ $(http_status "$base/.well-known/openid-configuration") == 200 ]] && break
  sleep 2
done
public_checks "$base" "$domain"
if [[ $first_deployment == yes ]]; then
  printf 'skip JWKS: first deployment, the first signing key comes with P1 (deploy/README.md)\n'
else
  check_at_least "JWKS lists a signing key" 1 "$(jwks_key_count "$base")"
fi
check "API ready (internal)" 200 \
  "$("${compose[@]}" exec -T api curl --silent --output /dev/null --write-out '%{http_code}' http://localhost:8080/ready || true)"
check "worker ready (internal)" 200 \
  "$("${compose[@]}" exec -T worker curl --silent --output /dev/null --write-out '%{http_code}' http://localhost:8081/ready || true)"
step checks

((failures == 0)) || failed "$failures post-deployment check(s)"
record ok
printf 'deployment=ok release=%s schema=%s total=%d ms\n' "$release" "$schema_after" $(($(now_ms) - started))
