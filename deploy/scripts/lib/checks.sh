# Checks shared by deploy/scripts/deploy.sh and deploy/scripts/smoke-production.sh. Source it, then
# define curl_public (curl with the options that reach the public origin) before public_checks.
# shellcheck shell=bash

failures=0

check() {
  local name=$1 expected=$2 actual=$3
  if [[ $actual == "$expected" ]]; then printf 'ok   %s\n' "$name"; else
    printf 'FAIL %s: expected %s, got %s\n' "$name" "$expected" "$actual"
    failures=$((failures + 1))
  fi
}

check_at_least() {
  local name=$1 minimum=$2 actual=$3
  if [[ $actual =~ ^[0-9]+$ ]] && ((actual >= minimum)); then printf 'ok   %s\n' "$name"; else
    printf 'FAIL %s: expected at least %s, got %s\n' "$name" "$minimum" "$actual"
    failures=$((failures + 1))
  fi
}

http_status() { curl_public -o /dev/null -w '%{http_code}' "$@" || true; }

jwks_key_count() { curl_public "$1/api/auth/jwks" | grep -o '"kid"' | wc -l | tr -d ' '; }

# Discovery with the exact issuer (SEC-01) and the endpoints Caddy must refuse (SEC-33).
# Usage: public_checks <base URL> <public domain>
public_checks() {
  local base=$1 domain=$2
  check "discovery 200" 200 "$(http_status "$base/.well-known/openid-configuration")"
  check "issuer is the public origin" "https://$domain/api/auth" \
    "$(curl_public "$base/.well-known/openid-configuration" | sed -E 's/.*"issuer":"([^"]+)".*/\1/')"
  local path
  for path in /metrics /api/metrics /health /api/health /ready /api/ready; do
    check "$path refused" 404 "$(http_status "$base$path")"
  done
}
