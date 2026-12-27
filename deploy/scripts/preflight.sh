#!/usr/bin/env bash
# Checks a production deployment before anything starts (NTAUTH-110, deploy/README.md): image
# digests and their cosign signature and SBOM attestation, the secret files, forbidden variables,
# the node exporter directory, free disk space and the Compose model. Reports every problem, prints
# no secret value, and exits non-zero when one check fails.
#
# Environment:
#   ENVIRONMENT_FILE   deploy/production.env
#   COMPOSE_FILE       compose.production.yaml (Compose syntax: several files separated by `:`)
#   SECRETS_DIR        deploy/secrets
#   BACKUP_DIR         ./backups (free space checked, as for backup-postgres.sh)
#   PREFLIGHT_MIN_FREE_MB          4096, per filesystem (Docker data root, backups)
#   PREFLIGHT_SKIP_SIGNATURES=yes  skip cosign, for images built locally; refused in production
#   COSIGN_REPOSITORY  NeoTamia/NTAuth, the repository whose oci.yaml workflow signs the images
#   IMAGE_VARIANT=infisical        api and worker images are ntauth-<app>-infisical (Coolify)
#   PREFLIGHT_SCOPE=images         only the image checks: before setting the digests of a Coolify
#                                  resource (deploy/README.md#coolify), the rest is Coolify's
set -euo pipefail

environment_file=${ENVIRONMENT_FILE:-deploy/production.env}
export COMPOSE_FILE=${COMPOSE_FILE:-compose.production.yaml}
secrets_dir=${SECRETS_DIR:-deploy/secrets}
backup_dir=${BACKUP_DIR:-./backups}
min_free_mb=${PREFLIGHT_MIN_FREE_MB:-4096}
repository=${COSIGN_REPOSITORY:-NeoTamia/NTAuth}

# Container users that read the secret files (bind mounts keep the host owner and mode): the api and
# worker images run as `bun` (uid 1000), Alertmanager as `nobody` (65534); PostgreSQL and Redis read
# theirs as root. Measured in docs/operations/evidence/2026-12-26-deploy-rollback-local.md.
bun_uid=1000
alertmanager_gid=65534
bun_secrets=(database_url redis_url better_auth_secrets data_encryption_keys smtp_password)
root_secrets=(postgres_password redis_password)
alertmanager_secrets=(ntfy_url ntfy_token watchdog_url)

errors=0
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
fail() {
  printf 'preflight: %s\n' "$*" >&2
  errors=$((errors + 1))
}
ok() { printf 'ok   %s\n' "$*"; }

# Last value of KEY in the environment file, without sourcing it (Compose env-file syntax).
env_value() {
  local value
  value=$(sed -n "s/^[[:space:]]*$1=//p" "$environment_file" | tail -n 1)
  value=${value%\"}
  value=${value#\"}
  value=${value%\'}
  printf '%s' "${value#\'}"
}

mode_of() { stat -c '%a' -- "$1"; }

command -v docker >/dev/null || { fail 'docker is not installed'; exit 1; }
docker compose version >/dev/null 2>&1 || { fail 'docker compose (v2) is not available'; exit 1; }
[[ -f $environment_file ]] || { fail "$environment_file is missing (copy deploy/production.env.example)"; exit 1; }

# The environment file chooses the images: nobody else may change it.
if (( 8#$(mode_of "$environment_file") & 8#022 )); then
  fail "$environment_file is writable by group or others (chmod 0600)"
fi

environment=${NTAUTH_ENVIRONMENT:-$(env_value NTAUTH_ENVIRONMENT)}
environment=${environment:-production}
[[ ${NODE_ENV:-} == production ]] && environment=production

# --- Images -----------------------------------------------------------------------------------
registry=$(env_value IMAGE_REGISTRY)
[[ -n $registry ]] || fail 'IMAGE_REGISTRY is empty'
declare -A digests=()
declare -A image_name=([api]=ntauth-api [worker]=ntauth-worker [web]=ntauth-web)
case ${IMAGE_VARIANT:-} in
  '') ;;
  infisical) image_name[api]=ntauth-api-infisical image_name[worker]=ntauth-worker-infisical ;;
  *) fail "IMAGE_VARIANT must be empty or infisical, got '$IMAGE_VARIANT'" ;;
esac
for app in api worker web; do
  variable="${app^^}_IMAGE_DIGEST"
  digest=$(env_value "$variable")
  if [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
    digests[$app]=$digest
  else
    fail "$variable must be one complete sha256 digest (sha256: and 64 hex digits), got '${digest:-empty}'"
  fi
done
(( ${#digests[@]} == 3 )) && ok 'image digests'

if [[ ${PREFLIGHT_SKIP_SIGNATURES:-} == yes ]]; then
  if [[ $environment == production ]]; then
    fail 'PREFLIGHT_SKIP_SIGNATURES=yes is refused in production (NTAUTH_ENVIRONMENT or NODE_ENV)'
  else
    printf 'skip cosign verification (NTAUTH_ENVIRONMENT=%s, local images)\n' "$environment"
  fi
elif ! command -v cosign >/dev/null; then
  fail 'cosign is not installed (docs/operations/releases.md); PREFLIGHT_SKIP_SIGNATURES=yes only outside production'
elif ! command -v jq >/dev/null; then
  fail 'jq is not installed (reads the SBOM attestation)'
else
  issuer=https://token.actions.githubusercontent.com
  for app in "${!digests[@]}"; do
    image="$registry/${image_name[$app]}@${digests[$app]}"
    # Only a release tag of this repository's OCI workflow (a branch build is signed too).
    identity="^https://github\\.com/${repository//./\\.}/\\.github/workflows/oci\\.yaml@refs/tags/$app-v"
    if ! cosign verify --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" \
      "$image" >/dev/null 2>"$log"; then
      fail "signature of $image does not verify for $identity:"
      tail -n 3 "$log" >&2
      continue
    fi
    packages=$(cosign verify-attestation --type spdxjson --certificate-identity-regexp "$identity" \
      --certificate-oidc-issuer "$issuer" "$image" 2>"$log" \
      | jq -r '.payload' | base64 -d | jq '.predicate.packages | length' 2>/dev/null | head -n 1) || true
    if [[ $packages =~ ^[0-9]+$ ]] && ((packages > 0)); then
      ok "$app signature and SBOM attestation ($packages packages)"
    else
      fail "SBOM attestation of $image does not verify or lists no package:"
      tail -n 3 "$log" >&2
    fi
  done
fi

if [[ ${PREFLIGHT_SCOPE:-} == images ]]; then
  ((errors == 0)) || { printf 'preflight failed: %d problem(s)\n' "$errors" >&2; exit 1; }
  printf 'preflight=ok scope=images environment=%s\n' "$environment"
  exit 0
fi

# --- Secrets ----------------------------------------------------------------------------------
if [[ ! -d $secrets_dir ]]; then
  fail "$secrets_dir is missing (deploy/README.md, first deployment step 2)"
else
  errors_before=$errors
  [[ $(mode_of "$secrets_dir") == 700 ]] || fail "$secrets_dir must have mode 0700, has $(mode_of "$secrets_dir")"
  [[ -O $secrets_dir ]] || fail "$secrets_dir must belong to the deployment account $(id -un)"

  check_secret() {
    local name=$1 path="$secrets_dir/$1" may_be_empty=${2:-no}
    if [[ ! -f $path || -L $path ]]; then
      fail "secret $name is missing (regular file $path)"
      return 1
    fi
    if [[ ! -r $path ]]; then
      fail "secret $name is not readable by $(id -un)"
      return 1
    fi
    if [[ ! -s $path ]]; then
      [[ $may_be_empty == yes ]] || fail "secret $name is empty"
      return 0
    fi
    # A trailing newline would become part of the value (URL, password, key).
    if [[ $(tail -c 1 -- "$path" | od -An -tx1 | tr -d ' ') =~ ^(0a|0d)$ ]]; then
      fail "secret $name ends with a newline (write it with printf '%s', not echo)"
    fi
  }
  # Mode and owner: the container user must read the bind-mounted file, nobody else on the host.
  for name in "${root_secrets[@]}" "${bun_secrets[@]}"; do
    may_be_empty=no
    [[ $name == smtp_password ]] && may_be_empty=yes
    check_secret "$name" "$may_be_empty" || continue
    path="$secrets_dir/$name"
    [[ $(mode_of "$path") == 600 ]] || fail "secret $name must have mode 0600, has $(mode_of "$path")"
    if [[ " ${bun_secrets[*]} " == *" $name "* && $(stat -c '%u' -- "$path") != "$bun_uid" ]]; then
      fail "secret $name must belong to uid $bun_uid (user bun of the api and worker images), belongs to $(stat -c '%u' -- "$path")"
    fi
  done
  for name in "${alertmanager_secrets[@]}"; do
    check_secret "$name" || continue
    path="$secrets_dir/$name"
    if [[ $(mode_of "$path") != 640 || $(stat -c '%g' -- "$path") != "$alertmanager_gid" ]]; then
      fail "secret $name must have mode 0640 and group $alertmanager_gid (Alertmanager runs as nobody), has $(mode_of "$path") and group $(stat -c '%g' -- "$path")"
    fi
  done

  # Shapes and consistency, read in this shell only (no value in a command line or the output).
  read_secret() { [[ -r $secrets_dir/$1 ]] && cat -- "$secrets_dir/$1" 2>/dev/null || true; }
  database_url=$(read_secret database_url)
  postgres_password=$(read_secret postgres_password)
  redis_url=$(read_secret redis_url)
  redis_password=$(read_secret redis_password)
  [[ -z $database_url || $database_url == postgres://*@postgres:5432/* ]] \
    || fail 'secret database_url must be postgres://ntauth:<password>@postgres:5432/ntauth'
  [[ -z $database_url || -z $postgres_password || $database_url == *":$postgres_password@"* ]] \
    || fail 'secret database_url does not contain the password of postgres_password'
  [[ -z $redis_url || $redis_url == redis://*@redis:6379* ]] \
    || fail 'secret redis_url must be redis://:<password>@redis:6379'
  [[ -z $redis_url || -z $redis_password || $redis_url == *":$redis_password@"* ]] \
    || fail 'secret redis_url does not contain the password of redis_password'
  [[ $(read_secret better_auth_secrets) =~ ^([0-9]+:[^,]+)(,[0-9]+:[^,]+)*$ || ! -s $secrets_dir/better_auth_secrets ]] \
    || fail 'secret better_auth_secrets must be <version>:<secret>[,<version>:<secret>...]'
  [[ $(read_secret data_encryption_keys) =~ ^(v[0-9]+:[^,]+)(,v[0-9]+:[^,]+)*$ || ! -s $secrets_dir/data_encryption_keys ]] \
    || fail 'secret data_encryption_keys must be v<version>:<base64 key>[,...]'
  for name in ntfy_url watchdog_url; do
    [[ $(read_secret "$name") == https://* || ! -r $secrets_dir/$name ]] || fail "secret $name must be an https:// URL"
  done
  unset database_url postgres_password redis_url redis_password
  (( errors == errors_before )) && ok "secrets in $secrets_dir"
fi

# --- Forbidden variables ----------------------------------------------------------------------
# BETTER_AUTH_SECRET (singular) bypasses the versioned list (the API refuses it); SMTP_ALLOW_INSECURE
# allows plain SMTP, for the development Mailpit only.
for variable in BETTER_AUTH_SECRET SMTP_ALLOW_INSECURE; do
  if grep -qE "^[[:space:]]*(export[[:space:]]+)?$variable=" "$environment_file"; then
    fail "$variable must not be defined in $environment_file"
  fi
  [[ -z ${!variable+set} ]] || fail "$variable must not be set in the deployment shell"
done

if [[ $environment == production && $(env_value CADDY_TLS) == internal ]]; then
  fail 'CADDY_TLS=internal (local CA) is refused in production: set the ACME account email'
fi

# --- Node exporter textfile directory ---------------------------------------------------------
textfile_dir=$(env_value NODE_EXPORTER_TEXTFILE_DIR)
textfile_dir=${textfile_dir:-/var/lib/node_exporter/textfile_collector}
if [[ ! -d $textfile_dir ]]; then
  fail "node exporter directory $textfile_dir is missing (sudo install -d -m 0755 -o ntauth -g ntauth $textfile_dir)"
else
  textfile_mode=$(mode_of "$textfile_dir")
  (( (8#$textfile_mode & 8#005) == 8#005 )) || fail "$textfile_dir must be readable by others (node exporter runs as nobody), has $textfile_mode"
  (( 8#$textfile_mode & 8#002 )) && fail "$textfile_dir must not be writable by others, has $textfile_mode"
  [[ -w $textfile_dir ]] || printf 'note %s is not writable by %s: the backup account must own it\n' "$textfile_dir" "$(id -un)"
  ok "node exporter directory $textfile_dir"
fi

# --- Disk space -------------------------------------------------------------------------------
docker_root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)
# The backup directory may not exist yet: its nearest existing parent holds it.
backup_fs=$backup_dir
while [[ ! -e $backup_fs && $backup_fs != / && $backup_fs != . ]]; do backup_fs=$(dirname -- "$backup_fs"); done
for path in ${docker_root:+"$docker_root"} "$backup_fs"; do
  free_mb=$(df -Pm -- "$path" 2>/dev/null | awk 'NR == 2 { print $4 }' || true)
  if [[ -z $free_mb ]]; then
    fail "cannot read the free space of $path"
  elif ((free_mb < min_free_mb)); then
    fail "only $free_mb MiB free for $path, $min_free_mb required (PREFLIGHT_MIN_FREE_MB)"
  else
    ok "$free_mb MiB free for $path"
  fi
done

# --- Compose model ----------------------------------------------------------------------------
compose=(docker compose --env-file "$environment_file")
if ! "${compose[@]}" config --quiet 2>"$log"; then
  fail "the Compose model ($COMPOSE_FILE) is invalid:"
  tail -n 5 "$log" >&2
else
  # Every image, ours and third-party, by digest: a tag can move.
  while IFS= read -r image; do
    [[ $image == *@sha256:* ]] || fail "image $image is not pinned by digest"
  done < <("${compose[@]}" config --images)
  # An override could still inject a forbidden variable into a service.
  if grep -qE '^[[:space:]]+(BETTER_AUTH_SECRET|SMTP_ALLOW_INSECURE):' < <("${compose[@]}" config); then
    fail 'a service of the Compose model defines BETTER_AUTH_SECRET or SMTP_ALLOW_INSECURE'
  fi
  ok "Compose model $COMPOSE_FILE"
fi

if ((errors > 0)); then
  printf 'preflight failed: %d problem(s)\n' "$errors" >&2
  exit 1
fi
printf 'preflight=ok environment=%s\n' "$environment"
