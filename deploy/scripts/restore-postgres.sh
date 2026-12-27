#!/usr/bin/env bash
# Restores an encrypted backup into a NEW database next to production, then validates it
# (docs/operations/backups.md). It never overwrites the `ntauth` database: switching to the restored
# copy is a separate, deliberate operator step.
# Usage: deploy/scripts/restore-postgres.sh BACKUP.dump.gpg ntauth_restore_<suffix>
set -euo pipefail

backup=${1:?usage: restore-postgres.sh BACKUP.dump.gpg RESTORE_DATABASE}
restore_database=${2:?usage: restore-postgres.sh BACKUP.dump.gpg RESTORE_DATABASE}
compose_file=${COMPOSE_FILE:-compose.production.yaml}
environment_file=${ENVIRONMENT_FILE:-deploy/production.env}
compose=(docker compose --env-file "$environment_file" -f "$compose_file")

if [[ ! $restore_database =~ ^ntauth_restore_[a-zA-Z0-9_]+$ ]]; then
  printf 'restore database must match ntauth_restore_[a-zA-Z0-9_]+\n' >&2
  exit 2
fi
test -f "$backup"
test -f "$backup.sha256"
sha256sum --check "$backup.sha256"

started=$(date +%s)
"${compose[@]}" exec -T postgres createdb --username ntauth "$restore_database"
gpg --batch --decrypt "$backup" \
  | "${compose[@]}" exec -T postgres \
      pg_restore --username ntauth --dbname "$restore_database" --exit-on-error --no-owner --no-acl

query() {
  "${compose[@]}" exec -T postgres psql --username ntauth --dbname "$restore_database" \
    --tuples-only --no-align --command "$1"
}
table_count=$(query "select count(*) from information_schema.tables where table_schema = 'public'")
migration_count=$(query "select count(*) from drizzle.__drizzle_migrations")
# The immutability triggers of the audit (SEC-27) must come back with the data.
audit_guard=$(query "select count(*) from pg_trigger where tgname like 'audit_events_%' and not tgisinternal")
jwks_count=$(query "select count(*) from jwks")
duration=$(($(date +%s) - started))

if (( table_count < 1 || migration_count < 1 || audit_guard < 1 )); then
  printf 'restoration validation failed: tables=%s migrations=%s audit_triggers=%s\n' \
    "$table_count" "$migration_count" "$audit_guard" >&2
  exit 1
fi
printf 'restore_database=%s tables=%s migrations=%s audit_triggers=%s signing_keys=%s rto_seconds=%s\n' \
  "$restore_database" "$table_count" "$migration_count" "$audit_guard" "$jwks_count" "$duration"
