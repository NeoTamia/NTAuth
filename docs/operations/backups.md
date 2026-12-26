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
  seuls des hash et des payloads chiffrés effacés en fin de vie). Les jobs email des 30 derniers
  jours y gardent un destinataire masqué (`jobs.recipient_hint`, NTAUTH-144), jamais l'adresse.
- Avec `BACKUP_METRICS_FILE`, une sauvegarde réussie écrit
  `ntauth_backup_last_success_timestamp_seconds` (date du manifeste) dans ce fichier, de façon
  atomique et en `0644`. Un échec ne le touche pas : l'alerte `NTAuthBackupMissing` se déclenche quand
  la dernière réussite a plus de 26 h, ou quand la métrique n'existe pas (jamais écrite ou plus
  collectée).

## Planification (timer systemd)

`deploy/systemd/` : `ntauth-backup.service` (sauvegarde puis purge, la purge seulement après une
sauvegarde réussie) et `ntauth-backup.timer` (tous les jours à 02:30 UTC, à 15 min près, rattrapé
au redémarrage si l'hôte était éteint).

1. Compte `ntauth`, propriétaire de `/srv/ntauth` (le dépôt de déploiement) et membre du groupe
   `docker`. Créer `/srv/ntauth/backups` et `/var/lib/ntauth/backup-gnupg` (`0700`, à lui), y
   importer **la clé publique seule** :
   `sudo -u ntauth GNUPGHOME=/var/lib/ntauth/backup-gnupg gpg --import backup-public.asc`.
2. `/etc/ntauth/backup.env` depuis `deploy/systemd/backup.env.example` (`0640`, `root:ntauth`,
   aucun secret) : empreinte de la clé, répertoires, rétention, `BACKUP_METRICS_FILE`.
3. Répertoire `/var/lib/node_exporter/textfile_collector` inscriptible par `ntauth`
   (`deploy/README.md`, premier déploiement) : le service `node-exporter` de
   `compose.production.yaml` le lit en lecture seule (`NODE_EXPORTER_TEXTFILE_DIR`) et le job `node`
   de `deploy/observability/prometheus.yml` le collecte. Le node exporter est dans la Compose et non
   sur l'hôte : le réseau `data` de Prometheus est interne et n'atteint pas l'hôte.
4. Installer et activer :

   ```sh
   sudo cp deploy/systemd/ntauth-backup.{service,timer} /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now ntauth-backup.timer
   sudo systemctl start ntauth-backup.service   # première sauvegarde tout de suite
   systemctl list-timers ntauth-backup.timer
   journalctl -u ntauth-backup.service
   ```

   Les chemins supposent `/srv/ntauth` : modifier ensemble `WorkingDirectory`, `ExecStart*` et
   `ReadWritePaths` si le dépôt est ailleurs. Le service tourne durci (`ProtectSystem=strict`,
   écriture limitée aux sauvegardes, au trousseau GPG et au répertoire du collecteur).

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
`docs/operations/evidence/`. Premier exercice : [`2026-12-25-restore-drill.md`](evidence/2026-12-25-restore-drill.md)
(perte du volume de données, RTO mesuré de 12 à 23 s en local pour 144 Mo).
