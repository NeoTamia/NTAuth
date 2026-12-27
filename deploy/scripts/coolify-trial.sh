#!/usr/bin/env bash
# Local trial of the Coolify and Infisical deployment (NTAUTH-146, deploy/README.md#coolify):
# - a throwaway official Infisical (deploy/smoke/compose.infisical.yaml) with the projects, secrets
#   and read-only machine identities the owner creates in the real one;
# - a stand-in for Coolify's proxy, caddy-docker-proxy (deploy/smoke/compose.coolify-edge.yaml), on
#   a shared network, connected to the resource's own network as Coolify does;
# - compose.coolify.yaml deployed as Coolify does in Raw mode (the variables in an env file, the
#   resource network as project), plus deploy/smoke/compose.coolify-trial.yaml for the plumbing;
# - images of two commits in a throwaway registry on 127.0.0.1 (real digests): N-1 on an empty
#   database, P1, N with the pre-deployment dump and its migration, then the rollback to N-1 by the
#   previous digests (what the owner does in Coolify), with deploy/coolify/verify.sh, a sign-in and
#   the SEC-32 and SEC-33 checks of the proxy chain after each deployment.
# Removes everything it created.
#
# Usage: deploy/scripts/coolify-trial.sh <N-1 commit> <N commit>
# Requires the shared Mailpit network, git, curl, jq and openssl. Ports on 127.0.0.1: TRIAL_HTTPS_PORT
# (58843) and TRIAL_HTTP_PORT (58880) for the edge, TRIAL_REGISTRY_PORT (58855), TRIAL_INFISICAL_PORT
# (58860). TRIAL_PROJECT (ntauth-coolify-trial) prefixes every Compose project, network and image.
# Evidence: docs/operations/evidence/2026-12-26-coolify-infisical-local.md.
set -euo pipefail
export LC_NUMERIC=C

(($# == 2)) || { printf 'usage: %s <N-1 commit> <N commit>\n' "$0" >&2; exit 2; }
previous_commit=$(git rev-parse --short "$1^{commit}")
next_commit=$(git rev-parse --short "$2^{commit}")
project=${TRIAL_PROJECT:-ntauth-coolify-trial}
https_port=${TRIAL_HTTPS_PORT:-58843}
http_port=${TRIAL_HTTP_PORT:-58880}
registry_port=${TRIAL_REGISTRY_PORT:-58855}
infisical_port=${TRIAL_INFISICAL_PORT:-58860}
registry="127.0.0.1:$registry_port/ntauth"
registry_image=registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
# Coolify names the resource's network and Compose project after the resource UUID.
resource=$project-r0
coolify_network=$project-coolify
infisical_network=$project-infisical
domain="auth.$project.localhost"
base="https://$domain:$https_port"

work=$(mktemp -d)
built=()
compose_env="$work/coolify.env"
compose=(docker compose --env-file "$compose_env" -p "$resource" -f compose.coolify.yaml
  -f deploy/smoke/compose.coolify-trial.yaml)
infisical_compose=(docker compose --env-file "$work/infisical.env" -p "$project-infisical"
  -f deploy/smoke/compose.infisical.yaml)
edge_compose=(docker compose -p "$project-edge" -f deploy/smoke/compose.coolify-edge.yaml)
export TRIAL_HTTPS_PORT=$https_port TRIAL_HTTP_PORT=$http_port TRIAL_COOLIFY_NETWORK=$coolify_network
export INFISICAL_NETWORK=$infisical_network

cleanup() {
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  "${edge_compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  "${infisical_compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker rm --force --volumes "$project-registry" "$project-neighbor" >/dev/null 2>&1 || true
  docker network rm "$resource" "$coolify_network" "$infisical_network" >/dev/null 2>&1 || true
  ((${#built[@]} == 0)) || docker image rm "${built[@]}" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

now_ms() { date +%s%3N; }
results=()
timed() {
  local name=$1 started
  shift
  started=$(now_ms)
  "$@"
  results+=("$(printf '%-36s %7.1f s' "$name" "$((($(now_ms) - started) / 100))e-1")")
}
fail() {
  printf 'trial failed: %s\n' "$*" >&2
  "${compose[@]}" logs --tail=30 api worker proxy >&2 || true
  exit 1
}
random() { openssl rand -base64 32 | tr -d '\n'; }
umask 077

# --- Images: N-1 and N with the Infisical entrypoint, in a throwaway registry -------------------
docker run --detach --name "$project-registry" --publish "127.0.0.1:$registry_port:5000" "$registry_image" >/dev/null
declare -A digest
push() {
  local image=$1
  docker push --quiet "$image" >/dev/null
  docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image" \
    | sed -n "s|^${image%:*}@||p" | head -n 1
}
build() {
  local commit=$1 app image target
  for app in api worker web; do
    image="$registry/ntauth-$app-infisical:trial-$commit"
    target=$app-infisical
    if [[ $app == web ]]; then
      # The web image has no secret, hence no Infisical variant.
      image="$registry/ntauth-web:trial-$commit"
      target=web
    fi
    if [[ $app == web ]] || git cat-file -e "$commit:docker/infisical-entrypoint.sh" 2>/dev/null; then
      git archive --format=tar "$commit" | docker build --quiet -f docker/Dockerfile --target "$target" \
        -t "$image" - >/dev/null
    else
      # A commit older than NTAUTH-146: its plain image plus the CLI and the entrypoint of N.
      git archive --format=tar "$commit" | docker build --quiet -f docker/Dockerfile --target "$app" \
        -t "$project-$app-plain:$commit" - >/dev/null
      built+=("$project-$app-plain:$commit")
      docker build --quiet -t "$image" - >/dev/null <<EOF
FROM $registry/ntauth-$app-infisical:trial-$next_commit AS infisical
FROM $project-$app-plain:$commit
COPY --from=infisical /usr/local/bin/infisical /usr/local/bin/infisical-entrypoint /usr/local/bin/
ENTRYPOINT ["infisical-entrypoint"]
CMD ["bun", "dist/index.js"]
EOF
    fi
    built+=("$image")
    digest[$commit-$app]=$(push "$image")
    [[ ${digest[$commit-$app]} =~ ^sha256:[0-9a-f]{64}$ ]] || fail "no registry digest for $image"
  done
}
timed "build and push N ($next_commit)" build "$next_commit"
timed "build and push N-1 ($previous_commit)" build "$previous_commit"

# --- Throwaway Infisical: projects, secrets, read-only machine identities -----------------------
cat > "$work/infisical.env" <<EOF
INFISICAL_DB_PASSWORD=$(openssl rand -hex 16)
INFISICAL_ENCRYPTION_KEY=$(random)
INFISICAL_AUTH_SECRET=$(random)
INFISICAL_PORT=$infisical_port
EOF
timed "start Infisical" "${infisical_compose[@]}" up -d --wait --wait-timeout 300 --quiet-pull
infisical="http://127.0.0.1:$infisical_port"
admin_token=$(curl -sf -X POST "$infisical/api/v1/admin/bootstrap" -H 'content-type: application/json' \
  -d "{\"email\":\"admin@trial.test\",\"password\":\"$(openssl rand -hex 16)\",\"organization\":\"ntauth-trial\"}" \
  | tee "$work/bootstrap.json" | jq -r '.identity.credentials.token')
organization=$(jq -r '.organization.id' "$work/bootstrap.json")
rm -f -- "$work/bootstrap.json"
infisical_api() {
  local method=$1 path=$2
  shift 2
  curl -sf -X "$method" "$infisical$path" -H "authorization: Bearer $admin_token" \
    -H 'content-type: application/json' "$@"
}
new_project() { infisical_api POST /api/v1/projects -d "{\"projectName\":\"$1\",\"type\":\"secret-manager\"}" | jq -r '.project.id'; }
set_secret() {
  jq -n --arg project "$1" --arg value "$3" '{projectId: $project, environment: "prod", secretPath: "/", secretValue: $value}' \
    | infisical_api POST "/api/v4/secrets/$2" -d @- >/dev/null
}
shared_project=$(new_project ntauth-shared)
api_project=$(new_project ntauth-api)
worker_project=$(new_project ntauth-worker)
better_auth_secrets="1:$(random)"
data_encryption_keys="v1:$(random)"
set_secret "$shared_project" DATA_ENCRYPTION_KEYS "$data_encryption_keys"
set_secret "$api_project" BETTER_AUTH_SECRETS "$better_auth_secrets"
set_secret "$worker_project" SMTP_PASSWORD "$(openssl rand -hex 12)"
declare -A client_id client_secret
new_identity() {
  local name=$1 identity project
  shift
  identity=$(infisical_api POST /api/v1/identities \
    -d "{\"name\":\"$name\",\"organizationId\":\"$organization\",\"role\":\"no-access\"}" | jq -r '.identity.id')
  client_id[$name]=$(infisical_api POST "/api/v1/auth/universal-auth/identities/$identity" \
    -d '{"accessTokenTTL":3600,"accessTokenMaxTTL":3600}' | jq -r '.identityUniversalAuth.clientId')
  client_secret[$name]=$(infisical_api POST "/api/v1/auth/universal-auth/identities/$identity/client-secrets" \
    -d '{"description":"trial"}' | jq -r '.clientSecret')
  # Viewer: read only, on these projects only (custom roles need Infisical Enterprise).
  for project in "$@"; do
    infisical_api POST "/api/v1/projects/$project/identity-memberships/$identity" -d '{"role":"viewer"}' >/dev/null
  done
}
new_identity ntauth-api "$shared_project" "$api_project"
new_identity ntauth-worker "$shared_project" "$worker_project"
# Least privilege: the API's identity cannot read the worker's project.
api_access=$(curl -sf -X POST "$infisical/api/v1/auth/universal-auth/login" -H 'content-type: application/json' \
  -d "{\"clientId\":\"${client_id[ntauth-api]}\",\"clientSecret\":\"${client_secret[ntauth-api]}\"}" | jq -r '.accessToken')
status=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $api_access" \
  "$infisical/api/v4/secrets?projectId=$worker_project&environment=prod&secretPath=%2F")
[[ $status == 403 ]] || fail "the API identity reads the worker project ($status)"
printf 'ok   the API identity cannot read ntauth-worker (%s)\n' "$status"
unset api_access

# --- Coolify stand-in: shared network, proxy, resource network ---------------------------------
docker network create "$coolify_network" >/dev/null
docker network create --attachable "$resource" >/dev/null
"${edge_compose[@]}" up -d --wait --quiet-pull >/dev/null
docker network connect "$resource" "$project-edge-edge-1"
edge_cidr=$(docker network inspect "$resource" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')
# A container of another project on Coolify's shared network, to probe from inside.
docker run --detach --name "$project-neighbor" --network "$coolify_network" --entrypoint sleep \
  "$registry/ntauth-web:trial-$next_commit" infinity >/dev/null
mkdir -m 0755 "$work/textfile"

postgres_password=$(openssl rand -hex 24)
redis_password=$(openssl rand -hex 24)
# The variables of the Coolify resource (Coolify writes them to the .env next to the Compose file).
cat > "$compose_env" <<EOF
IMAGE_REGISTRY=$registry
API_IMAGE_DIGEST=
WORKER_IMAGE_DIGEST=
WEB_IMAGE_DIGEST=
NTAUTH_DOMAIN=$domain
EDGE_NETWORK=$resource
POSTGRES_PASSWORD=$postgres_password
REDIS_PASSWORD=$redis_password
INFISICAL_API_URL=http://infisical:8080
INFISICAL_ENV=prod
INFISICAL_SHARED_PROJECT_ID=$shared_project
INFISICAL_API_PROJECT_ID=$api_project
INFISICAL_WORKER_PROJECT_ID=$worker_project
INFISICAL_API_CLIENT_ID=${client_id[ntauth-api]}
INFISICAL_API_CLIENT_SECRET=${client_secret[ntauth-api]}
INFISICAL_WORKER_CLIENT_ID=${client_id[ntauth-worker]}
INFISICAL_WORKER_CLIENT_SECRET=${client_secret[ntauth-worker]}
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_FROM=NTAuth <no-reply@$domain>
NTFY_URL=https://ntfy.invalid/$project
NTFY_TOKEN=tk_trial
WATCHDOG_URL=https://watchdog.invalid/ping/$project
NODE_EXPORTER_TEXTFILE_DIR=$work/textfile
EOF
use_release() {
  local commit=$1 app
  for app in api worker web; do
    sed -i "s|^${app^^}_IMAGE_DIGEST=.*|${app^^}_IMAGE_DIGEST=${digest[$commit-$app]}|" "$compose_env"
  done
}
container() { "${compose[@]}" ps --quiet "$1"; }
sql() { "${compose[@]}" exec -T postgres psql --username ntauth --dbname ntauth --no-psqlrc -Atc "$1"; }
# What Coolify does on a deployment of a Compose resource: the pre-deployment command in the
# running postgres container (skipped on a first deployment), then `up`, then the post-deployment
# command in the new api container; verify.sh runs the public checks.
deploy() {
  local first=${1:-}
  if [[ -n $(container postgres) ]]; then
    dump=$(docker exec "$(container postgres)" sh -c "$(tail -n 1 deploy/coolify/pre-deployment.sh)") \
      || fail 'pre-deployment command'
    printf 'pre-deployment dump %s\n' "$dump"
  fi
  "${compose[@]}" up -d --wait --wait-timeout 240 --quiet-pull --remove-orphans >/dev/null 2>"$work/up.err" \
    || { cat "$work/up.err" >&2; fail 'up --wait'; }
  docker exec "$(container api)" curl -fsS -o /dev/null http://localhost:8080/ready || fail 'post-deployment command'
  for _ in {1..30}; do
    [[ $(curl -s -o /dev/null -w '%{http_code}' --insecure --resolve "$domain:$https_port:127.0.0.1" \
      "$base/.well-known/openid-configuration") == 200 ]] && break
    sleep 2
  done
  VERIFY_CURL_OPTIONS="--insecure --resolve $domain:$https_port:127.0.0.1" deploy/coolify/verify.sh "$base" ${first:+"$first"} \
    || fail "verify.sh after $(env_value API_IMAGE_DIGEST)"
}
env_value() { sed -n "s/^$1=//p" "$compose_env"; }

curl_public() { curl --silent --show-error --insecure --resolve "$domain:$https_port:127.0.0.1" "$@"; }
admin_email=admin@trial.test
admin_password=$(openssl rand -base64 24)
sign_in() {
  local status
  status=$(curl_public -o /dev/null -w '%{http_code}' -H "origin: https://$domain" -H 'content-type: application/json' \
    --data "{\"email\":\"$admin_email\",\"password\":\"$admin_password\"}" "$base/api/auth/sign-in/email")
  [[ $status == 200 ]] || fail "sign-in answered $status on $1"
  printf 'ok   sign-in through the edge on %s\n' "$1"
}

# --- N-1 on an empty database, then P1 ---------------------------------------------------------
printf '\n== deploy N-1 (%s), empty database\n' "$previous_commit"
use_release "$previous_commit"
timed "deploy N-1 (first deployment)" deploy --first-deployment
# P1: the operator commands need the secrets too, so they go through the entrypoint.
api_exec() { "${compose[@]}" exec -T "$@"; }
api_exec -e "PW=$admin_password" api sh -c "printf %s \"\$PW\" > /tmp/admin-password && \
  NTAUTH_BOOTSTRAP_ADMIN_EMAIL=$admin_email NTAUTH_BOOTSTRAP_ADMIN_NAME=Admin \
  NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE=/tmp/admin-password infisical-entrypoint bun cli/bootstrap-admin.js; \
  rm -f /tmp/admin-password" >"$work/p1.log" 2>&1 || { cat "$work/p1.log" >&2; fail 'bootstrap-admin'; }
api_exec -e NTSCOUT_REDIRECT_URIS=https://ntscout.example.test/auth/callback api \
  infisical-entrypoint bun cli/seed-ntscout.js >"$work/p1.log" 2>&1 || { cat "$work/p1.log" >&2; fail 'seed-ntscout'; }
printf 'ok   P1 through infisical-entrypoint (bootstrap-admin, seed-ntscout)\n'
sign_in N-1

# --- N: pre-deployment dump, migration --------------------------------------------------------
printf '\n== deploy N (%s)\n' "$next_commit"
use_release "$next_commit"
timed "deploy N (dump and migration)" deploy
[[ $(docker exec "$(container postgres)" sh -c 'ls /var/lib/postgresql/pre-deploy/*.dump | wc -l') -ge 1 ]] \
  || fail 'no pre-deployment dump'
schema_n=$(sql 'select max(name) from drizzle.__drizzle_migrations')
printf 'schema after N: %s\n' "$schema_n"
sign_in N

# --- The proxy chain (SEC-32, SEC-33, SEC-01) --------------------------------------------------
printf '\n== proxy chain\n'
# EDGE_PROXY_CIDRS left unset, as on Coolify: the NTAuth Caddy reads the edge network's subnet.
trusted=$("${compose[@]}" logs --no-log-prefix proxy 2>&1 | sed -n 's/^proxy: X-Forwarded-For trusted from \(.*\) only$/\1/p' | tail -n 1)
[[ $trusted == "${edge_cidr%.*/*}".*/"${edge_cidr#*/}" ]] || fail "the NTAuth Caddy trusts '$trusted', not $edge_cidr"
printf 'ok   the NTAuth Caddy trusts X-Forwarded-For from %s only (network %s)\n' "$trusted" "$edge_cidr"
# password_forgot_ip: 20 requests per IP per 15 min. Forged X-Forwarded-For values must not open new
# buckets: the 21st request from this machine is limited.
forgot() { curl_public -o /dev/null -w '%{http_code}' -H "origin: https://$domain" -H 'content-type: application/json' \
  "$@" "$base/api/v1/password/forgot"; }
for i in $(seq 1 20); do
  forgot -H "x-forwarded-for: 203.0.113.$i" --data "{\"email\":\"probe$i@trial.test\"}" >/dev/null
done
status=$(forgot -H 'x-forwarded-for: 203.0.113.99' --data '{"email":"probe99@trial.test"}')
[[ $status == 429 ]] || fail "forged X-Forwarded-For opened a new rate limit bucket ($status)"
printf 'ok   forged X-Forwarded-For ignored: 21st request from one client limited (429)\n'
# Another client (a container of another project on Coolify's network) has its own bucket: the API
# sees the real client, not the edge proxy or the NTAuth Caddy.
edge_ip=$(docker inspect "$project-edge-edge-1" --format "{{(index .NetworkSettings.Networks \"$coolify_network\").IPAddress}}")
status=$(docker exec "$project-neighbor" curl -s -o /dev/null -w '%{http_code}' --insecure \
  --resolve "$domain:443:$edge_ip" -H "origin: https://$domain" -H 'content-type: application/json' \
  --data '{"email":"neighbor@trial.test"}' "https://$domain/api/v1/password/forgot")
[[ $status == 204 ]] || fail "a second client shares the first one's bucket ($status)"
printf 'ok   a second client has its own bucket (204): X-Forwarded-For carries the real client\n'
# From Coolify's shared network, neither the NTAuth Caddy nor the API is reachable directly.
for target in "proxy:80" "api:8080" "$(docker inspect "$(container proxy)" --format "{{(index .NetworkSettings.Networks \"$resource\").IPAddress}}"):80"; do
  if docker exec "$project-neighbor" curl -s -o /dev/null --max-time 3 "http://$target/" 2>/dev/null; then
    fail "$target is reachable from Coolify's shared network"
  fi
done
printf 'ok   the NTAuth Caddy and the API are unreachable from the shared network\n'
for service in postgres redis api worker web prometheus alertmanager node-exporter; do
  networks=$(docker inspect "$(container "$service")" --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}')
  [[ $networks != *"$resource "* ]] || fail "$service is on the edge proxy's network"
done
[[ $(docker inspect "$(container proxy)" --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}') == *"$resource "* ]] \
  || fail 'the NTAuth Caddy is not on the edge proxy network'
printf 'ok   only the NTAuth Caddy is on the edge proxy network (%s)\n' "$resource"

# --- Secrets ------------------------------------------------------------------------------------
printf '\n== secrets\n'
# The application process has its secrets, and neither the access token nor the client secret.
app_env() {
  docker exec "$(container "$1")" sh -c 'for p in /proc/[0-9]*; do
    if tr "\0" " " < "$p/cmdline" 2>/dev/null | grep -q "^bun dist/index.js"; then tr "\0" "\n" < "$p/environ"; fi
  done' | cut -d= -f1 | sort -u
}
for service in api worker; do
  names=$(app_env "$service")
  grep -qx DATA_ENCRYPTION_KEYS <<< "$names" || fail "$service has no DATA_ENCRYPTION_KEYS"
  if grep -qxE 'INFISICAL_TOKEN|INFISICAL_UNIVERSAL_AUTH_CLIENT_(ID|SECRET)' <<< "$names"; then
    fail "$service sees its Infisical credentials"
  fi
done
grep -qx BETTER_AUTH_SECRETS <<< "$(app_env api)" || fail 'api has no BETTER_AUTH_SECRETS'
printf 'ok   api and worker processes: secrets from Infisical, no token or client secret\n'
# No value in the logs of the stack.
logs=$("${compose[@]}" logs --no-log-prefix 2>&1)
for value in "$better_auth_secrets" "${data_encryption_keys#v1:}" "${client_secret[ntauth-api]}" \
  "${client_secret[ntauth-worker]}" "$postgres_password" "$redis_password"; do
  [[ $logs != *"$value"* ]] || fail 'a secret value is in the logs'
done
printf 'ok   no secret value in the logs (%d lines)\n' "$(wc -l <<< "$logs")"
# Alertmanager: its three files on a tmpfs of its own, its variables gone from the process.
am=$(container alertmanager)
[[ $(docker exec "$am" stat -c '%a %u' /run/secrets/ntfy_url /run/secrets/ntfy_token /run/secrets/watchdog_url | sort -u) == '600 65534' ]] \
  || fail 'Alertmanager secret files are not 0600 nobody'
alertmanager_env=$(docker exec "$am" sh -c 'for p in /proc/[0-9]*; do
  if tr "\0" " " < "$p/cmdline" 2>/dev/null | grep -q "^/bin/alertmanager"; then tr "\0" "\n" < "$p/environ"; fi
done' | cut -d= -f1)
[[ -n $alertmanager_env ]] || fail 'Alertmanager process not found'
! grep -qxE 'NTFY_URL|NTFY_TOKEN|WATCHDOG_URL' <<< "$alertmanager_env" || fail 'Alertmanager still has its variables'
printf 'ok   Alertmanager reads its secrets from a tmpfs (0600, nobody)\n'
for _ in {1..20}; do
  targets_up=$("${compose[@]}" exec -T prometheus wget -qO- http://localhost:9090/api/v1/targets | grep -o '"health":"up"' | wc -l)
  ((targets_up == 3)) && break
  sleep 3
done
((targets_up == 3)) || fail "Prometheus targets up: $targets_up of 3"
printf 'ok   Prometheus targets up (3)\n'
# Resident memory: the two `infisical run` parents and bun, in each container; then a graceful stop.
rss_of() {
  docker exec "$(container "$1")" sh -c "for p in /proc/[0-9]*; do
    if tr '\\0' ' ' < \$p/cmdline 2>/dev/null | grep -q '^$2'; then sed -n 's/^VmRSS:[[:space:]]*//p' \$p/status; fi
  done" | paste -sd ' '
}
for service in api worker; do
  results+=("$(printf '%-36s %s' "  $service: RSS of infisical run" "$(rss_of "$service" 'infisical run')")")
  results+=("$(printf '%-36s %s' "  $service: RSS of bun" "$(rss_of "$service" 'bun dist/index.js')")")
  results+=("$(printf '%-36s %s' "  $service: memory / limit" \
    "$(docker stats --no-stream --format '{{.MemUsage}}' "$(container "$service")")")")
done
worker_container=$(container worker)
started=$(now_ms)
docker stop "$worker_container" >/dev/null
results+=("$(printf '%-36s %7.1f s' "  worker stop (SIGTERM forwarded)" "$((($(now_ms) - started) / 100))e-1")")
grep -q '"event":"server.stopped"' < <("${compose[@]}" logs --no-log-prefix worker 2>&1) \
  || fail 'the worker did not log server.stopped: SIGTERM not forwarded'
printf 'ok   SIGTERM reaches the worker through infisical run (server.stopped logged)\n'
docker start "$worker_container" >/dev/null

# --- Rollback by the previous digests ----------------------------------------------------------
printf '\n== roll back to N-1 by the previous digests\n'
use_release "$previous_commit"
timed "roll back to N-1 (variables + deploy)" deploy
[[ $(sql 'select max(name) from drizzle.__drizzle_migrations') == "$schema_n" ]] || fail 'the rollback changed the schema'
[[ $(docker inspect "$(container api)" --format '{{.Config.Image}}') == *"@${digest[$previous_commit-api]}" ]] \
  || fail 'api does not run the N-1 digest'
printf 'ok   api runs the N-1 digest on schema %s\n' "$schema_n"
sign_in "N-1 on schema N"

printf '\n== durations\n'
printf '%s\n' "${results[@]}"
printf 'coolify trial passed\n'
