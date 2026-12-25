# Sauvegardes et restauration

Objectifs V1 : RPO 24 h (une sauvegarde quotidienne), RTO 1 h. Redis ne se sauvegarde pas : il ne
porte que des compteurs de limites et un cache de 5 s, reconstruits au redémarrage (SEC-28).

## Sauvegarde

```sh
BACKUP_GPG_RECIPIENT=<id de clé> BACKUP_DIR=/srv/ntauth/backups deploy/scripts/backup-postgres.sh
BACKUP_DIR=/srv/ntauth/backups BACKUP_RETENTION_DAYS=30 deploy/scripts/prune-backups.sh
```

- `pg_dump` au format custom, chiffré à la volée par GPG (le dump en clair ne touche jamais le
  disque), empreinte SHA-256 et manifeste JSON, fichiers en `0600`.
- La clé privée GPG n'est **pas** sur le serveur : elle sert seulement à la restauration.
- La base contient des données chiffrées (TOTP, outbox) : une sauvegarde sans `DATA_ENCRYPTION_KEYS`
  ne permet pas de les relire. Sauvegarder les fichiers de `deploy/secrets/` à part, dans un coffre,
  jamais avec les dumps. Aucun token d'invitation ou de reset utilisable n'est dans un dump (SEC-11 :
  seuls des hash et des payloads chiffrés effacés en fin de vie).
- Planifier les deux commandes par un timer systemd quotidien, et exporter
  `ntauth_backup_last_success_timestamp_seconds` (date du dernier manifeste) pour l'alerte
  `NTAuthBackupMissing`.

## Restauration

```sh
deploy/scripts/restore-postgres.sh /srv/ntauth/backups/ntauth-<horodatage>.dump.gpg ntauth_restore_<suffixe>
```

Le script vérifie l'empreinte, restaure dans une **nouvelle** base `ntauth_restore_*` (jamais dans
`ntauth`), puis valide : tables, migrations Drizzle, triggers d'immutabilité de l'audit (SEC-27) et
nombre de clés de signature. Il affiche la durée (RTO mesuré).

Basculer sur la copie restaurée (incident réel) :

1. arrêter l'API et le worker (`docker compose ... stop api worker`) ;
2. renommer les bases : `alter database ntauth rename to ntauth_broken_<date>;` puis
   `alter database ntauth_restore_<suffixe> rename to ntauth;` ;
3. redémarrer avec **les mêmes** `BETTER_AUTH_SECRETS` et `DATA_ENCRYPTION_KEYS` que lors de la
   sauvegarde (sinon l'API refuse de démarrer, SEC-15) ;
4. vérifier `/ready`, une connexion admin et la découverte OIDC, puis conserver la base cassée le
   temps de l'analyse.

Tester une restauration au moins une fois par trimestre et consigner la durée dans
`docs/operations/evidence/`.
