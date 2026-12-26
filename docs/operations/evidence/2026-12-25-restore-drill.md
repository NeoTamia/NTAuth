# Exercice de restauration chronométré, 2026-12-25 (TM-15, NTAUTH-130)

Première restauration réelle consignée, faite en local avec les scripts du dépôt. À refaire en
staging, puis au moins une fois par trimestre (`../backups.md`).

## Conditions

- Projet Compose jetable `ntauth-tops` : PostgreSQL 18.4 (`postgres:18.4-trixie`, même digest que la
  production) publié sur `127.0.0.1:56432`, Redis 8.10 sur `127.0.0.1:56489`. Docker 29.10.1,
  GnuPG 2.4.9, Bun 1.5.0, poste de développement (24 processeurs logiques, SSD NVMe).
- Base `ntauth` : les 4 migrations, le platform admin et la clé de signature de
  `db:bootstrap-admin` (P1), le service et le client NTScout de `db:seed:ntscout`, plus un volume
  synthétique : 50 000 comptes et 300 000 événements d'audit. 144 Mo sur disque.
- Clé GPG jetable (`cv25519`) générée pour l'exercice dans un `GNUPGHOME` temporaire. En
  production, seule la clé publique est sur le serveur.
- Scripts utilisés tels quels, avec `COMPOSE_FILE`, `ENVIRONMENT_FILE`, `BACKUP_DIR`,
  `BACKUP_METRICS_FILE` et `GNUPGHOME` pointés sur le projet jetable :
  `deploy/scripts/backup-postgres.sh` et `deploy/scripts/restore-postgres.sh`.

## Déroulé

1. Empreinte de la source : nombre de lignes et condensé MD5, indépendant de l'ordre, de chacune des
   30 tables de `public` et du journal `drizzle.__drizzle_migrations`.
2. Sauvegarde : `deploy/scripts/backup-postgres.sh` (dump `pg_dump -Fc` chiffré à la volée, empreinte
   SHA-256, manifeste, métrique `ntauth_backup_last_success_timestamp_seconds` écrite dans
   `BACKUP_METRICS_FILE`).
3. Destruction : conteneur PostgreSQL supprimé **et volume de données supprimé**
   (`docker compose rm --stop --force postgres`, `docker volume rm ntauth-tops_pg`), soit la perte du
   serveur de base. Le chronomètre RTO part de là.
4. Nouveau PostgreSQL vide (`docker compose up -d --wait postgres`), puis
   `deploy/scripts/restore-postgres.sh <dump> ntauth_restore_drill` : vérification de l'empreinte,
   restauration dans une nouvelle base, contrôles du script.
5. Bascule selon `backups.md` : `alter database ntauth rename to ntauth_broken_20261225;` puis
   `alter database ntauth_restore_drill rename to ntauth;`.
6. Vérification : empreinte recalculée et comparée (`diff`), mise à jour d'un événement d'audit
   refusée par le trigger restauré (SEC-27), démarrage de l'API sur la base restaurée avec les mêmes
   `BETTER_AUTH_SECRETS` et `DATA_ENCRYPTION_KEYS` : `/ready`, découverte OIDC, JWKS et connexion du
   platform admin par mot de passe. Le chronomètre s'arrête au premier `200` de `/ready`.

## Résultats

| Mesure                                      | Passe 1 | Passe 2 |
| ------------------------------------------- | ------: | ------: |
| Sauvegarde (dump chiffré de 18 Mo)          |   4,0 s |   4,5 s |
| Script de restauration (`rto_seconds`)      |    11 s |     5 s |
| Destruction jusqu'à `/ready` en `200` (RTO) |  22,6 s |  11,9 s |

La passe 1 a révélé un défaut de l'outil de mesure (format des décimales sous une locale française),
pas des scripts : elle est gardée pour la durée, plus lente à froid. Sortie de la passe 2 (chemins
locaux abrégés en `<drill>`) :

```text
== Source database
size 144 MB, users 50001, audit_events 300002, jwks 1
== 1. Backup (deploy/scripts/backup-postgres.sh)
backup_seconds=4.5 file=ntauth-20261225T173916Z.dump.gpg size=18M
-rw------- ntauth-20261225T173916Z.dump.gpg
-rw------- ntauth-20261225T173916Z.dump.gpg.json
-rw------- ntauth-20261225T173916Z.dump.gpg.sha256
{"created_at":"2026-12-25T17:39:21Z","file":"ntauth-20261225T173916Z.dump.gpg","rpo_hours":24}
# HELP ntauth_backup_last_success_timestamp_seconds Unix time of the last successful NTAuth database backup.
# TYPE ntauth_backup_last_success_timestamp_seconds gauge
ntauth_backup_last_success_timestamp_seconds 1798220361
== 2. Destruction: container and data volume removed (loss of the database server)
volumes left named ntauth-tops_pg: 0
== 3. New empty PostgreSQL, then restore (deploy/scripts/restore-postgres.sh)
<drill>/backups/ntauth-20261225T173916Z.dump.gpg: OK
restore_database=ntauth_restore_drill tables=30 migrations=4 audit_triggers=2 signing_keys=1 rto_seconds=5
restore_script_seconds=4.9
== 4. Switch (backups.md): rename the databases
ALTER DATABASE
ALTER DATABASE
== 5. Verification: data identical to the source
fingerprints identical (32 lines)
update of audit_events refused by the restored trigger
== 6. API on the restored database, same BETTER_AUTH_SECRETS and DATA_ENCRYPTION_KEYS
ready: 200
issuer: https://web.ntauth.localhost/api/auth
jwks keys: 1
admin sign-in: 200 redirect,token,user
== RTO
destruction_to_api_ready_seconds=11.9 (restore script 4.9 s)
```

## Conclusion

- Les données restaurées sont identiques à la source (30 tables et journal des migrations), les
  triggers d'immutabilité de l'audit reviennent avec elles, et l'API redémarre sur la copie : `/ready`,
  découverte OIDC, JWKS et connexion par mot de passe fonctionnent.
- RTO mesuré : 12 à 23 s pour 144 Mo, très loin de l'objectif d'une heure. En production s'y ajoutent
  la récupération de la clé privée GPG hors ligne, la copie du dump depuis le stockage distant et
  l'arrêt de l'API et du worker : ces gestes humains dominent la durée et sont à chronométrer en
  staging.
- La métrique écrite par la sauvegarde est celle que lit l'alerte `NTAuthBackupMissing`, testée par
  `deploy/observability/alerts.test.yml` (promtool).

## Réserves

- Mesure locale, sur un volume synthétique : à refaire en staging avec une copie de taille réelle.
- La clé privée GPG était sur la même machine pour l'exercice ; en production elle n'est jamais sur
  le serveur.
- Le timer systemd (`deploy/systemd/`) a été vérifié par `systemd-analyze verify` et
  `systemd-analyze calendar`, pas installé sur un hôte : à faire au premier déploiement.
