#!/usr/bin/env bash
# Local deploy and rollback drill (NTAUTH-110, 113): builds the images of two commits, pushes them to
# a throwaway registry on 127.0.0.1 (real digests), then with deploy/scripts/deploy.sh deploys N-1,
# deploys N (its migrations run), rolls back to N-1 by the previous digests without any down.sql
# (N-1 runs on schema N), and rolls forward to N again. Between the steps it writes through the API
# (sign-in, password reset email job) and checks the database. Removes everything it created.
#
# Fails when N-1 does not run on schema N (sign-in, email job, worker, schema errors in the logs) or
# when the rollback or the failing migration leaves a schema other than N's (pg_dump --schema-only).
#
# Usage: deploy/scripts/rollback-drill.sh <N-1 commit> <N commit>
# Requires the shared Mailpit network, gpg, git and curl; runs as the deployment account (uid 1000)
# or as root (CI), since preflight.sh reads the secrets. Ports: DRILL_HTTPS_PORT (58943),
# DRILL_HTTP_PORT (58980), DRILL_REGISTRY_PORT (58955), all on 127.0.0.1. DRILL_PROJECT (ntauth-drill).
# Build cache (CI, .github/workflows/migration-drill.yaml): DRILL_BUILDER, a buildx builder with the
# docker-container driver (images loaded with --load); DRILL_CACHE_DIR, a local BuildKit cache read
# from <dir>/<target> by both builds, written by the N-1 build to <dir>.new/<target>.
# DRILL_SUMMARY_FILE (default $GITHUB_STEP_SUMMARY): Markdown summary appended at exit.
# Evidence: docs/operations/evidence/2026-12-26-deploy-rollback-local.md.
set -euo pipefail
export LC_NUMERIC=C

(($# == 2)) || { printf 'usage: %s <N-1 commit> <N commit>\n' "$0" >&2; exit 2; }
previous_commit=$(git rev-parse --short "$1^{commit}")
next_commit=$(git rev-parse --short "$2^{commit}")
[[ $previous_commit != "$next_commit" ]] || { printf 'N-1 and N are the same commit (%s)\n' "$next_commit" >&2; exit 2; }
project=${DRILL_PROJECT:-ntauth-drill}
https_port=${DRILL_HTTPS_PORT:-58943}
registry_port=${DRILL_REGISTRY_PORT:-58955}
registry="127.0.0.1:$registry_port/ntauth"
registry_container="$project-registry"
domain="auth.$project.localhost"
registry_image=registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
postgres_image=postgres:18.4-trixie@sha256:a02db8cac496f15b094798a38254f14d6e00741f709360e5e00bb6668ea31636

work=$(mktemp -d)
secrets="$work/secrets"
export ENVIRONMENT_FILE="$work/production.env"
export COMPOSE_FILE=compose.production.yaml:deploy/smoke/compose.drill.yaml
export COMPOSE_PROJECT_NAME=$project
export SECRETS_DIR=$secrets DRILL_SECRETS_DIR=$secrets
export RELEASE_DIR="$work/releases" BACKUP_DIR="$work/backups"
export GNUPGHOME="$work/gnupg" BACKUP_GPG_RECIPIENT=drill@ntauth.invalid
export DEPLOY_RESOLVE=127.0.0.1 PREFLIGHT_SKIP_SIGNATURES=yes
compose=(docker compose --env-file "$ENVIRONMENT_FILE")
built=()

now_ms() { date +%s%3N; }
drill_started=$(now_ms)
probe_pid=
results=()
summary_file=${DRILL_SUMMARY_FILE:-${GITHUB_STEP_SUMMARY:-}}
summary() {
  local status=$1
  [[ -n $summary_file ]] || return 0
  {
    printf '### Deploy and rollback drill: %s\n\n' "$([[ $status == 0 ]] && echo passed || echo "**failed**")"
    # shellcheck disable=SC2016 # Markdown code spans
    printf -- '- N-1 `%s`, N `%s`\n' "$previous_commit" "$next_commit"
    printf -- '- migrations added by N: %s\n' "${new_migrations:-none}"
    printf -- '- total: %s s\n' "$((($(now_ms) - drill_started) / 1000))"
    [[ $status == 0 ]] || printf -- '- failure: %s\n' "${failure:-see the job log}"
    printf '\n```text\n'
    printf '%s\n' "${results[@]}"
    printf '```\n'
  } >> "$summary_file"
}
cleanup() {
  local status=$?
  summary "$status" || true
  [[ -z $probe_pid ]] || kill "$probe_pid" 2>/dev/null || true
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker rm --force --volumes "$registry_container" >/dev/null 2>&1 || true
  ((${#built[@]} == 0)) || docker image rm "${built[@]}" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

timed() {
  local name=$1 started
  shift
  started=$(now_ms)
  "$@"
  results+=("$(printf '%-34s %7.1f s' "$name" "$((($(now_ms) - started) / 100))e-1")")
}
failure=
fail() {
  failure=$*
  printf 'drill failed: %s\n' "$*" >&2
  "${compose[@]}" logs --tail=40 api worker >&2 || true
  exit 1
}
sql() { "${compose[@]}" exec -T postgres psql --username ntauth --dbname ntauth --no-psqlrc -Atc "$1"; }
# The whole schema, applied migrations included (pg_dump's random \restrict key left out).
schema_dump() {
  { "${compose[@]}" exec -T postgres pg_dump --username ntauth --dbname ntauth --schema-only --no-owner \
    && sql 'select hash, name from drizzle.__drizzle_migrations order by name'; } | grep -vE '^\\(un)?restrict '
}

# --- Throwaway registry and images ------------------------------------------------------------
docker run --detach --name "$registry_container" --publish "127.0.0.1:$registry_port:5000" "$registry_image" >/dev/null
declare -A digest
cache_dir=${DRILL_CACHE_DIR:-}
build() {
  local commit=$1 target image options
  for target in api worker web; do
    image="$registry/ntauth-$target:drill-$commit"
    options=()
    [[ -z ${DRILL_BUILDER:-} ]] || options+=(--builder "$DRILL_BUILDER" --load)
    if [[ -n $cache_dir ]]; then
      [[ ! -d $cache_dir/$target ]] || options+=(--cache-from "type=local,src=$cache_dir/$target")
      # Only N-1, the base branch: the next run of the same pull request finds it whole.
      [[ $commit != "$previous_commit" ]] || options+=(--cache-to "type=local,dest=$cache_dir.new/$target,mode=max")
    fi
    git archive --format=tar "$commit" | docker buildx build --quiet "${options[@]}" -f docker/Dockerfile \
      --target "$target" -t "$image" - >/dev/null
    built+=("$image")
    digest[$commit-$target]=$(docker push --quiet "$image" >/dev/null && docker inspect --format \
      '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | sed -n "s|^$registry/ntauth-$target@||p" | head -n 1)
    [[ ${digest[$commit-$target]} =~ ^sha256:[0-9a-f]{64}$ ]] || fail "no registry digest for $image"
  done
}
timed "build and push N-1 ($previous_commit)" build "$previous_commit"
timed "build and push N ($next_commit)" build "$next_commit"

# --- Secrets with the production modes (preflight.sh) -----------------------------------------
umask 077
mkdir -m 0700 "$secrets" "$GNUPGHOME" "$BACKUP_DIR"
random() { openssl rand -base64 32 | tr -d '\n'; }
postgres_password=$(openssl rand -hex 24)
redis_password=$(openssl rand -hex 24)
printf '%s' "$postgres_password" > "$secrets/postgres_password"
printf '%s' "$redis_password" > "$secrets/redis_password"
printf 'postgres://ntauth:%s@postgres:5432/ntauth' "$postgres_password" > "$secrets/database_url"
printf 'redis://:%s@redis:6379' "$redis_password" > "$secrets/redis_url"
printf '1:%s' "$(random)" > "$secrets/better_auth_secrets"
printf 'v1:%s' "$(random)" > "$secrets/data_encryption_keys"
printf '' > "$secrets/smtp_password"
printf 'https://ntfy.invalid/%s' "$project" > "$secrets/ntfy_url"
printf 'tk_drill' > "$secrets/ntfy_token"
printf 'https://watchdog.invalid/ping/%s' "$project" > "$secrets/watchdog_url"
unset postgres_password redis_password
chmod 0640 "$secrets/ntfy_url" "$secrets/ntfy_token" "$secrets/watchdog_url"
# Group nobody for Alertmanager: chgrp to a group the account is not in needs root (sudo on a VPS).
docker run --rm --volume "$secrets:/secrets" --entrypoint chgrp "$postgres_image" 65534 \
  /secrets/ntfy_url /secrets/ntfy_token /secrets/watchdog_url
# The secrets of api and worker belong to uid 1000 (user bun), as preflight.sh requires: already the
# case for a deployment account of uid 1000; otherwise (CI, as root) chown them.
if [[ $(id -u) != 1000 ]]; then
  docker run --rm --volume "$secrets:/secrets" --entrypoint chown "$postgres_image" 1000 /secrets/database_url \
    /secrets/redis_url /secrets/better_auth_secrets /secrets/data_encryption_keys /secrets/smtp_password
fi
mkdir -m 0755 "$work/textfile"
gpg --batch --quiet --passphrase '' --quick-generate-key "$BACKUP_GPG_RECIPIENT" default default never \
  2>"$work/gpg.err" || { cat -- "$work/gpg.err" >&2; fail 'backup key (gpg-agent needs a GNUPGHOME under 108 characters)'; }

cat > "$ENVIRONMENT_FILE" <<EOF
NTAUTH_ENVIRONMENT=local
IMAGE_REGISTRY=$registry
API_IMAGE_DIGEST=
WORKER_IMAGE_DIGEST=
WEB_IMAGE_DIGEST=
NTAUTH_DOMAIN=$domain
CADDY_TLS=internal
PROXY_BIND=127.0.0.1
PROXY_HTTPS_PORT=$https_port
PROXY_HTTP_PORT=${DRILL_HTTP_PORT:-58980}
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_FROM=NTAuth <no-reply@$domain>
NODE_EXPORTER_TEXTFILE_DIR=$work/textfile
NTSCOUT_REDIRECT_URIS=https://ntscout.example.test/auth/callback
EOF
chmod 0600 "$ENVIRONMENT_FILE"
use_release() {
  local commit=$1 target
  for target in api worker web; do
    sed -i "s|^${target^^}_IMAGE_DIGEST=.*|${target^^}_IMAGE_DIGEST=${digest[$commit-$target]}|" "$ENVIRONMENT_FILE"
  done
}
deploy() { CONFIRM_DEPLOY=yes deploy/scripts/deploy.sh || fail "deploy.sh: $*"; }

# --- Traffic and database checks --------------------------------------------------------------
base="https://$domain:$https_port"
curl_public() { curl --silent --show-error --insecure --resolve "$domain:$https_port:127.0.0.1" "$@"; }
admin_email=admin@drill.test
admin_password=$(openssl rand -base64 24)
sign_in() {
  local status
  status=$(curl_public -o /dev/null -w '%{http_code}' -H "origin: https://$domain" -H 'content-type: application/json' \
    --data "{\"email\":\"$admin_email\",\"password\":\"$admin_password\"}" "$base/api/auth/sign-in/email")
  [[ $status == 200 ]] || fail "sign-in answered $status on $1"
  printf 'ok   sign-in on %s\n' "$1"
}
forgot_password() {
  local before after
  before=$(sql 'select count(*) from jobs')
  curl_public -o /dev/null -H "origin: https://$domain" -H 'content-type: application/json' \
    --data "{\"email\":\"$admin_email\"}" "$base/api/v1/password/forgot"
  after=$(sql 'select count(*) from jobs')
  # The route answers 204 even on failure (SEC-25): only the table tells.
  ((after == before + 1)) || fail "password reset job not written on $1 (jobs $before -> $after)"
  printf 'ok   password reset job written on %s\n' "$1"
}
# The worker claims the jobs (it refuses the plain Mailpit in production mode, so it retries them).
worker_claims_jobs() {
  local pending
  for _ in {1..30}; do
    pending=$(sql "select count(*) from jobs where attempts = 0")
    [[ $pending == 0 ]] && { printf 'ok   worker claimed every job on %s\n' "$1"; return; }
    sleep 2
  done
  fail "worker left $pending job(s) unclaimed on $1"
}
no_schema_errors() {
  if "${compose[@]}" logs api worker 2>&1 | grep -iE 'column .* does not exist|undefined column|42703|42P01'; then
    fail "schema error in the logs on $1"
  fi
  printf 'ok   no schema error in the api and worker logs on %s\n' "$1"
}
# Public availability during a deployment: the discovery document every 200 ms, then the longest
# run of answers other than 200.
probe_start() {
  while :; do
    printf '%s %s\n' "$(now_ms)" "$(curl_public -o /dev/null -w '%{http_code}' --max-time 1 \
      "$base/.well-known/openid-configuration" 2>/dev/null || true)"
    sleep 0.2
  done > "$work/probe" &
  probe_pid=$!
}
probe_stop() {
  kill "$probe_pid" 2>/dev/null || true
  wait "$probe_pid" 2>/dev/null || true
  probe_pid=
  results+=("$(awk -v name="$1" '
    $2 != "200" && start == "" { start = $1; count = 0 }
    $2 != "200" { count++ }
    $2 == "200" && start != "" { if ($1 - start > longest) { longest = $1 - start; failed = count }; start = "" }
    END { printf "%-34s %7.1f s (%d failed probes)", "  public outage, " name, longest / 1000, failed }' "$work/probe")")
}
# Migration time as the API logs it (migrations.started to migrations.completed).
migration_time() {
  results+=("$("${compose[@]}" logs --no-log-prefix api 2>/dev/null | grep -E '"event":"migrations\.(started|completed)"' \
    | tail -n 2 | sed -E 's/.*"time":"([^"]+)".*/\1/' | while read -r time; do date -d "$time" +%s%3N; done \
    | awk -v name="$1" 'NR == 1 { a = $1 } NR == 2 { printf "%-34s %7.3f s", "  migrations, " name, ($1 - a) / 1000 }')")
}
migrations_of() { git ls-tree --name-only "$1" packages/database/migrations/ | xargs -n1 basename | sort; }
migration_name=$(migrations_of "$next_commit" | tail -n 1)
# shellcheck disable=SC2016 # Markdown code spans
new_migrations=$(comm -13 <(migrations_of "$previous_commit") <(migrations_of "$next_commit") | sed 's/.*/`&`/' | paste -sd ' ')

# --- Drill ------------------------------------------------------------------------------------
printf '\n== deploy N-1 (%s), empty database\n' "$previous_commit"
use_release "$previous_commit"
timed "deploy N-1 (first deployment)" deploy N-1
migration_time "N-1, every migration"
"${compose[@]}" exec -T -e "PW=$admin_password" api sh -c \
  "printf %s \"\$PW\" > /tmp/admin-password && NTAUTH_BOOTSTRAP_ADMIN_EMAIL=$admin_email NTAUTH_BOOTSTRAP_ADMIN_NAME=Admin NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE=/tmp/admin-password bun cli/bootstrap-admin.js; rm -f /tmp/admin-password" >/dev/null
"${compose[@]}" exec -T -e NTSCOUT_REDIRECT_URIS -e DATABASE_URL_FILE=/run/secrets/database_url api bun cli/seed-ntscout.js >/dev/null
sign_in N-1
forgot_password N-1
worker_claims_jobs N-1

printf '\n== deploy N (%s), migration %s\n' "$next_commit" "$migration_name"
use_release "$next_commit"
probe_start
timed "deploy N (backup and migration)" deploy N
probe_stop N
migration_time "N, its new migrations"
[[ $(sql 'select max(name) from drizzle.__drizzle_migrations') == "$migration_name" ]] || fail "schema is not $migration_name after N"
schema_dump > "$work/schema-n"
sign_in N
forgot_password N
worker_claims_jobs N

printf '\n== roll back to N-1 by the previous digests, no down.sql\n'
# What deploy.sh prints as its rollback command: the last successful release with other images.
previous_release=$(awk '$3 == "ok" { print $2 }' "$RELEASE_DIR/history" | head -n 1)
cp -- "$RELEASE_DIR/$previous_release" "$ENVIRONMENT_FILE"
probe_start
timed "roll back to N-1 on schema N" deploy rollback
probe_stop "N-1 on schema N"
migration_time "N-1 on schema N, none"
schema_dump | cmp --silent - "$work/schema-n" || fail 'the rollback to N-1 changed schema N'
printf 'ok   schema N unchanged by the rollback (%s)\n' "$migration_name"
sign_in "N-1 on schema N"
forgot_password "N-1 on schema N"
worker_claims_jobs "N-1 on schema N"
no_schema_errors "N-1 on schema N"

printf '\n== roll forward to N again\n'
use_release "$next_commit"
probe_start
timed "roll forward to N" deploy roll-forward
probe_stop "N again"
sign_in "N again"
forgot_password "N again"
worker_claims_jobs "N again"
no_schema_errors "N again"

printf '\n== failing migration: deploy.sh fails, the schema stays N, the printed rollback restores N\n'
# N's API image plus a migration that adds a column, then fails: the transaction must undo both.
broken="$registry/ntauth-api:drill-broken"
docker build --quiet -t "$broken" - >/dev/null <<EOF
FROM $registry/ntauth-api@${digest[$next_commit-api]}
COPY --chown=bun:bun <<'SQL' migrations/20261231000000_drill_failure/migration.sql
ALTER TABLE "jobs" ADD COLUMN "drill_failure" integer;
--> statement-breakpoint
SELECT 1 / 0;
SQL
EOF
built+=("$broken")
docker push --quiet "$broken" >/dev/null
broken_digest=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$broken" \
  | sed -n "s|^$registry/ntauth-api@||p" | head -n 1)
sed -i "s|^API_IMAGE_DIGEST=.*|API_IMAGE_DIGEST=$broken_digest|" "$ENVIRONMENT_FILE"
probe_start
started=$(now_ms)
if CONFIRM_DEPLOY=yes DEPLOY_WAIT_TIMEOUT=60 deploy/scripts/deploy.sh > "$work/broken.out" 2> "$work/broken.err"; then
  fail 'the release with a failing migration deployed'
fi
results+=("$(printf '%-34s %7.1f s' "failing migration, until failure" "$((($(now_ms) - started) / 100))e-1")")
grep -E '^(deployment failed|rollback to|  cp -- )' "$work/broken.err"
grep -m 1 '"event":"startup.failed"' < <("${compose[@]}" logs --no-log-prefix api 2>/dev/null) \
  || fail 'the API did not log startup.failed'
[[ $(sql 'select max(name) from drizzle.__drizzle_migrations') == "$migration_name" ]] \
  || fail 'the failed migration was recorded'
[[ $(sql "select count(*) from information_schema.columns where table_name = 'jobs' and column_name = 'drill_failure'") == 0 ]] \
  || fail 'the failed migration left its column'
schema_dump | cmp --silent - "$work/schema-n" || fail 'the failed migration left a modified schema'
printf 'ok   failed migration rolled back: schema still %s\n' "$migration_name"
rollback_command=$(grep -A 1 '^rollback to the previous digests' "$work/broken.err" | tail -n 1)
[[ $rollback_command == *"cp -- "* ]] || fail 'deploy.sh printed no rollback command'
# Exactly what deploy.sh printed.
timed "rollback command printed" eval "$rollback_command"
probe_stop "failing migration and rollback"
sign_in "N after the failed release"
forgot_password "N after the failed release"
worker_claims_jobs "N after the failed release"

printf '\n== history (%s)\n' "$RELEASE_DIR/history"
cat -- "$RELEASE_DIR/history"
printf '\n== durations\n'
printf '%s\n' "${results[@]}"
printf 'rollback drill passed\n'
