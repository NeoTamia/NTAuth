# Pre-deployment command of the Coolify resource (NTAUTH-146, deploy/README.md#coolify), container
# `postgres`: paste the last line into the field. Coolify runs it with `docker exec <container> sh -c`
# in the running PostgreSQL, before it stops the old containers, so before the new API applies its
# migrations. A custom-format dump on the database volume itself (same data, same access as the
# volume, never encrypted elsewhere), the three most recent kept. Not a backup: the encrypted daily
# backup of the host stays (docs/operations/backups.md). Skipped by Coolify on a first deployment.
# shellcheck shell=sh disable=SC2012 # ls -t on the dumps this command names itself
set -eu; umask 077; d=/var/lib/postgresql/pre-deploy; mkdir -p "$d"; pg_dump --username ntauth --dbname ntauth --format custom --file "$d/ntauth-$(date -u +%Y%m%dT%H%M%SZ).dump"; ls -1t "$d"/*.dump | tail -n +4 | xargs -r rm -f --; ls -1t "$d"/*.dump | head -n 1
