#!/usr/bin/env bash
# Encrypted logical backup of the production database (docs/operations/backups.md).
# Usage: BACKUP_GPG_RECIPIENT=<key id> deploy/scripts/backup-postgres.sh
# Writes ntauth-<UTC timestamp>.dump.gpg, its SHA-256 and a JSON manifest to BACKUP_DIR (0600).
# The dump never touches the disk unencrypted. Secrets stay in deploy/secrets, not in the dump name.
# With BACKUP_METRICS_FILE (a `.prom` file in the node exporter textfile directory), a success also
# sets ntauth_backup_last_success_timestamp_seconds, read by the NTAuthBackupMissing alert. A failed
# run leaves the file untouched, so the alert fires once the last success is 26 hours old.
set -euo pipefail

backup_dir=${BACKUP_DIR:-./backups}
# Compose reads COMPOSE_FILE itself: one file, or several separated by `:` (deploy/scripts/deploy.sh).
export COMPOSE_FILE=${COMPOSE_FILE:-compose.production.yaml}
environment_file=${ENVIRONMENT_FILE:-deploy/production.env}
recipient=${BACKUP_GPG_RECIPIENT:?set BACKUP_GPG_RECIPIENT}
metrics_file=${BACKUP_METRICS_FILE:-}
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
output="$backup_dir/ntauth-$timestamp.dump.gpg"
partial="$output.partial"
metrics_partial="$metrics_file.$$.partial"

umask 077
mkdir -p "$backup_dir"
trap 'rm -f -- "$partial" "$metrics_partial"' EXIT

docker compose --env-file "$environment_file" exec -T postgres \
  pg_dump --username ntauth --dbname ntauth --format custom --compress=9 --no-owner --no-acl \
  | gpg --batch --yes --trust-model always --recipient "$recipient" --encrypt --output "$partial"

test -s "$partial"
mv -- "$partial" "$output"
sha256sum "$output" > "$output.sha256"
completed=$(date -u +%s)
printf '{"created_at":"%s","file":"%s","rpo_hours":24}\n' \
  "$(date -u -d "@$completed" +%Y-%m-%dT%H:%M:%SZ)" "$(basename "$output")" > "$output.json"
chmod 0600 "$output" "$output.sha256" "$output.json"

if [[ -n $metrics_file ]]; then
  # Written next to the target then renamed: the collector never reads a half-written file.
  {
    printf '# HELP ntauth_backup_last_success_timestamp_seconds Unix time of the last successful NTAuth database backup.\n'
    printf '# TYPE ntauth_backup_last_success_timestamp_seconds gauge\n'
    printf 'ntauth_backup_last_success_timestamp_seconds %s\n' "$completed"
  } > "$metrics_partial"
  chmod 0644 "$metrics_partial"
  mv -- "$metrics_partial" "$metrics_file"
fi
trap - EXIT
printf '%s\n' "$output"
