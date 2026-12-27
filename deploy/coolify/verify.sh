#!/usr/bin/env bash
# Post-deployment checks of a Coolify deployment (NTAUTH-146, deploy/README.md#coolify), run from
# any machine: the checks of deploy.sh that only need the public origin (deploy/scripts/lib/checks.sh),
# plus the headers and the body limit that the NTAuth Caddy must keep behind the edge proxy.
# Usage: deploy/coolify/verify.sh <public base URL, https://auth.example.com> [--first-deployment]
# VERIFY_CURL_OPTIONS adds curl options (e.g. "--resolve auth.example.com:443:127.0.0.1 --insecure").
set -euo pipefail

base=${1:?usage: $0 <public base URL> [--first-deployment]}
base=${base%/}
first_deployment=${2:-}
domain=${base#https://}
domain=${domain%%[:/]*}
read -r -a curl_options <<< "${VERIFY_CURL_OPTIONS:-}"
curl_public() { curl --silent --show-error --max-time 10 "${curl_options[@]}" "$@"; }

# shellcheck source=deploy/scripts/lib/checks.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/../scripts/lib/checks.sh"

public_checks "$base" "$domain"
if [[ $first_deployment == --first-deployment ]]; then
  printf 'skip JWKS: first deployment, the first signing key comes with P1\n'
else
  check_at_least "JWKS lists a signing key" 1 "$(jwks_key_count "$base")"
fi
headers=$(curl_public -D - -o /dev/null "$base/sign-in")
check "HSTS" 1 "$(grep -ci '^strict-transport-security: max-age=63072000' <<< "$headers" || true)"
check "no Server header" 0 "$(grep -ci '^server:' <<< "$headers" || true)"
# One byte over 1 MiB, refused by the NTAuth Caddy before the API (V2-NV1).
check "body over 1 MiB refused" 413 "$(head -c 1048577 /dev/zero | curl_public -o /dev/null -w '%{http_code}' \
  -H 'content-type: application/json' --data-binary @- "$base/api/v1/password/forgot" || true)"

if ((failures > 0)); then
  printf 'verify failed: %d check(s)\n' "$failures" >&2
  exit 1
fi
printf 'verify=ok %s\n' "$base"
