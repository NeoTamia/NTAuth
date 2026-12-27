#!/bin/sh
# Entrypoint of the api-infisical and worker-infisical images (NTAUTH-146, deploy/README.md#coolify):
# signs in to the owner's Infisical with the service's Universal Auth machine identity (read only),
# then runs the command with the secrets of INFISICAL_SHARED_PROJECT_ID (optional, the secrets both
# services read) and of INFISICAL_PROJECT_ID (the service's own, which win on a duplicate name), in
# environment INFISICAL_ENV and folder INFISICAL_PATH, as process variables. Prints identifiers only,
# never a value. The command sees neither the client secret nor the access token. Secrets are read
# once, at startup: restart the service after a rotation.
set -eu

: "${INFISICAL_API_URL:?INFISICAL_API_URL is required (the self-hosted Infisical, https://...)}"
: "${INFISICAL_PROJECT_ID:?INFISICAL_PROJECT_ID is required}"
: "${INFISICAL_UNIVERSAL_AUTH_CLIENT_ID:?INFISICAL_UNIVERSAL_AUTH_CLIENT_ID is required}"
: "${INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET:?INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET is required}"
INFISICAL_ENV=${INFISICAL_ENV:-prod}
INFISICAL_PATH=${INFISICAL_PATH:-/}
INFISICAL_SHARED_PROJECT_ID=${INFISICAL_SHARED_PROJECT_ID:-}
export INFISICAL_DISABLE_UPDATE_CHECK=true INFISICAL_DISABLE_TELEMETRY=1

if [ -n "$INFISICAL_SHARED_PROJECT_ID" ]; then
  printf 'infisical: loading %s:%s of shared project %s\n' \
    "$INFISICAL_ENV" "$INFISICAL_PATH" "$INFISICAL_SHARED_PROJECT_ID" >&2
fi
printf 'infisical: loading %s:%s of project %s from %s\n' \
  "$INFISICAL_ENV" "$INFISICAL_PATH" "$INFISICAL_PROJECT_ID" "$INFISICAL_API_URL" >&2

# The CLI reads the client id and secret from these variables, never from the command line (a
# command line shows in `ps` on the host).
if ! token=$(infisical login --method=universal-auth --domain="$INFISICAL_API_URL" --plain --silent \
  --telemetry=false); then
  printf 'infisical: sign-in failed at %s (machine identity %s)\n' \
    "$INFISICAL_API_URL" "$INFISICAL_UNIVERSAL_AUTH_CLIENT_ID" >&2
  exit 1
fi
[ -n "$token" ] || { printf 'infisical: empty access token\n' >&2; exit 1; }
unset INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET
INFISICAL_TOKEN=$token
export INFISICAL_TOKEN
unset token

# `infisical run` stays the parent and forwards signals; `env -u` keeps the access token and the
# identity out of the application's environment. No reference expansion: a `$` in a password stays.
set -- env -u INFISICAL_TOKEN -u INFISICAL_UNIVERSAL_AUTH_CLIENT_ID "$@"
set -- infisical run --domain="$INFISICAL_API_URL" --projectId="$INFISICAL_PROJECT_ID" \
  --env="$INFISICAL_ENV" --path="$INFISICAL_PATH" --expand=false --silent --log-format=json \
  --telemetry=false -- "$@"
if [ -n "$INFISICAL_SHARED_PROJECT_ID" ]; then
  set -- infisical run --domain="$INFISICAL_API_URL" --projectId="$INFISICAL_SHARED_PROJECT_ID" \
    --env="$INFISICAL_ENV" --path="$INFISICAL_PATH" --expand=false --silent --log-format=json \
    --telemetry=false -- "$@"
fi
# The application's exit status reaches Docker as 1 (the CLI's), a signal as itself.
exec "$@"
