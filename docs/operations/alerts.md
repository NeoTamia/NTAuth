# Alertes et premiers gestes

Règles : `deploy/observability/alerts.yml` (Prometheus sur le réseau Compose `data`, configuration
`deploy/observability/prometheus.yml`). Les métriques ne sont jamais exposées par le proxy public
(SEC-33). Les journaux sont du JSON à événements nommés, corrélés par `requestId` (également dans
l'en-tête `x-request-id` et dans chaque problème RFC 9457).

## Validation des règles

Les règles et leurs tests unitaires (`deploy/observability/alerts.test.yml`) se vérifient avec
`promtool`, dans l'image Prometheus (job CI `operations`) :

```sh
promtool() {
  docker run --rm --entrypoint /bin/promtool -v "$PWD/deploy/observability:/etc/prometheus:ro" \
    prom/prometheus:v3.7.3@sha256:49214755b6153f90a597adcbff0252cc61069f8ab69ce8411285cd4a560e8038 "$@"
}
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/alerts.yml
promtool test rules /etc/prometheus/alerts.test.yml
```

## API indisponible

`NTAuthApiDown`. `docker compose ... ps api` puis `logs --tail=200 api`. Un événement
`startup.failed` nomme la variable en cause (`DATABASE_URL`, `DATA_ENCRYPTION_KEYS`,
`BETTER_AUTH_SECRETS`...), jamais sa valeur : voir `secret-rotation.md` si c'est un trousseau. Une
migration en échec est annulée et bloque le démarrage : corriger, puis redéployer l'image précédente
si besoin (les migrations restent rétrocompatibles).

## Worker indisponible

`NTAuthWorkerDown` : les emails (invitations, resets, notifications MFA) et les purges sont arrêtés.
Les jobs restent en base (`available`) et partiront au redémarrage, rien n'est perdu.

## Erreurs API

`NTAuthApiErrors`. Chercher `request.failed` dans les journaux de l'API (type d'erreur, `requestId`)
et corréler avec un utilisateur via l'audit (`request_id`).

## Latence

`NTAuthEffectivePoliciesSlow`, `NTAuthTokenSlow`. Seuils issus du test de charge (SEC-16,
`evidence/`). Vérifier Redis (`NTAuthIamCacheDegraded`), la saturation du pool PostgreSQL
(`DATABASE_POOL_MAX`, défaut 10, dimensionné par le test de charge) et la charge CPU de l'hôte.

## Redis

`NTAuthRateLimitDegraded`, `NTAuthIamCacheDegraded`. Redis injoignable : les limites passent sur
un limiteur mémoire par processus (toujours actives, SEC-28), les policies effectives sont lues dans
PostgreSQL, `/ready` répond `503`. Aucun accès n'est accordé sur erreur. L'API se reconnecte seule
après le retour de Redis (test `bun run test:chaos`).

## Limites

`NTAuthRateLimitSpike`. Regarder la règle (`rule`) : `auth_sign_in*` = force brute probable sur un
compte (audit `rate_limit.locked`, `auth.sign_in` refusés) ; `oauth_token_ip` = le BFF NTScout
dépasse le plafond par IP, à relever par `RATE_LIMIT_OAUTH_TOKEN_IP=<limite>/<secondes>` si le
trafic est légitime.

## Emails

`NTAuthEmailFailed`, `NTAuthEmailRetrying`. Le code d'erreur stable est dans
`jobs.last_error_code` (jamais le message SMTP). Un job `failed` a perdu son payload chiffré
(SEC-11) : il faut recréer l'invitation ou refaire la demande de reset.

## Sauvegardes

`NTAuthBackupMissing` : aucune sauvegarde réussie depuis 26 h, ou métrique
`ntauth_backup_last_success_timestamp_seconds` absente (timer non installé, `BACKUP_METRICS_FILE`
non défini, node exporter non collecté). `systemctl status ntauth-backup.timer`, puis
`journalctl -u ntauth-backup.service` : une erreur de `pg_dump`, de GPG (clé publique absente du
trousseau) ou de disque plein arrête le service avant la purge. Relancer avec
`systemctl start ntauth-backup.service` une fois corrigé. Voir `backups.md`.

## Sécurité

À surveiller dans l'audit (écran `/admin/audit`, export NDJSON) : `mfa.locked`,
`rate_limit.locked`, `authorization.denied`, `oauth.refresh.replay_detected` (rejeu d'un refresh
token, famille révoquée), `oauth.signing_key.rotated`, `mfa.reset`, `platform_role.*`.

### Reprise : plus aucun platform admin actif

Les routes refusent de suspendre, désactiver, supprimer ou rétrograder le dernier platform admin
actif (`409 LAST_PLATFORM_ADMIN_REQUIRED`), y compris quand deux admins agissent l'un sur l'autre en
même temps (V2-15). Si l'état arrive quand même (restauration partielle, intervention SQL), la CLI
`db:bootstrap-admin` ne crée rien tant qu'une affectation existe. Réactiver un admin suspendu ou
désactivé, en le nommant par son email, puis vérifier :

```sql
begin;
update "user" set status = 'active', status_changed_at = now()
where email = 'admin@example.com' and status in ('suspended', 'deactivated')
  and id in (select user_id from platform_role_assignments where role = 'platform_admin');
select count(*) from platform_role_assignments p join "user" u on u.id = p.user_id
where p.role = 'platform_admin' and u.status = 'active'; -- attendu : 1 ou plus
commit;
```

L'admin se reconnecte (ses sessions ont été révoquées par la suspension) et repasse l'élévation MFA.
Un compte `deleted` ne se réactive pas : créer un nouvel admin avec la CLI après avoir retiré les
affectations orphelines (`delete from platform_role_assignments where user_id = '<id>'`).
