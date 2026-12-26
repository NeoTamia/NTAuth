# Alertes et premiers gestes

Règles : `deploy/observability/alerts.yml`, évaluées par le Prometheus de `compose.production.yaml`
(configuration `deploy/observability/prometheus.yml`), envoyées par son Alertmanager
(`deploy/observability/alertmanager.yml`) vers ntfy. Prometheus, Alertmanager et le node exporter
sont sur le réseau interne `data`, sans port publié ni route Caddy : les métriques ne sont jamais
exposées par le proxy public (SEC-33). Les journaux sont du JSON à événements nommés, corrélés par
`requestId` (également dans l'en-tête `x-request-id` et dans chaque problème RFC 9457).

## Notifications

Récepteur : un topic ntfy (décision du 2026-12-25), sur un **serveur ntfy auto-hébergé hors du VPS
de NTAuth** (décision du 2026-12-26) : contrôle d'accès actif avec `deny-all` par défaut, un compte en
écriture seule sur le topic dont le jeton sert à Alertmanager, un compte en lecture seule pour le
téléphone (mise en place : [`deploy/README.md`](../../deploy/README.md#premier-déploiement)).
Alertmanager 0.35 n'a pas d'intégration ntfy :
il poste son webhook standard (`webhook_configs`) sur l'URL du topic, avec l'en-tête
`X-Template: alertmanager`, et ntfy (2.39) le met en forme avec son template intégré. Sur le
téléphone :

- titre `🚨 Alert: <nom de l'alerte>`, puis `✅ Resolved: <nom>` au retour à la normale
  (`send_resolved`) ;
- corps : état, sévérité, résumé (`summary`), instance et heure de début de chaque alerte du groupe
  (8 au plus, ntfy refuse les messages de plus de 4 Kio) ;
- priorité ntfy `high` pour les alertes `critical` (le téléphone sonne), normale pour `warning` ;
  tag `ntauth`.

Une notification par nom d'alerte (`group_by: [alertname]`), envoyée 30 s après le déclenchement,
puis toutes les 4 h tant que l'alerte dure ; la résolution part au tour suivant du groupe (5 min au
plus). L'URL du topic et le jeton d'accès sont les secrets Compose `ntfy_url` et `ntfy_token`, lus
par Alertmanager dans `/run/secrets/` à chaque envoi : ils n'apparaissent ni dans la configuration,
ni dans la Compose, ni dans les journaux. Leur création est décrite dans
[`deploy/README.md`](../../deploy/README.md#premier-déploiement).

Un envoi en échec est réessayé jusqu'au tour suivant du groupe, puis journalisé par Alertmanager
(`Notify for alerts failed`) et compté dans `alertmanager_notifications_failed_total`. Si
Prometheus, Alertmanager ou l'hôte tombe, plus rien ne part vers ntfy : c'est la veille externe qui
prévient (ci-dessous).

Apprise (envisagé, non retenu) se brancherait par un `webhook_configs` vers son API, avec un
`payload` qui produit `title` et `body` : voir `deploy/README.md`.

Exercice local de bout en bout : `deploy/scripts/alerting-drill.sh` (ntfy jetable en HTTPS, API
arrêtée, métrique de sauvegarde absente puis trop vieille, chaque alerte reçue puis résolue).
Preuve : [`evidence/2026-12-25-alerting-local.md`](evidence/2026-12-25-alerting-local.md).

## Veille externe

`Watchdog` (NTAUTH-143) est toujours active (`vector(1)`, sévérité `none`). Alertmanager la route vers
le seul récepteur `watchdog`, jamais vers ntfy, et la renvoie toutes les 2 min (`repeat_interval` de
1 min, vérifié à chaque tour de groupe de 1 min ; sans notification de résolution) à l'URL de ping
d'un dead man's switch externe (`deploy/secrets/watchdog_url` : healthchecks.io, moniteur « push »
d'Uptime Kuma ou équivalent, hors du VPS). Ce service alerte, par son propre canal, quand les pings
cessent :

- Alertmanager arrêté, ou sans accès sortant : les pings cessent tout de suite ;
- Prometheus arrêté : Alertmanager garde l'alerte jusqu'à son expiration (4 min au plus sans
  renouvellement de Prometheus ; un dernier ping 2 min après l'arrêt dans l'exercice), puis les pings
  cessent ;
- hôte arrêté ou injoignable : les deux à la fois.

Réglage conseillé du service : période de 2 min, tolérance de 5 min, soit une alerte 7 à 11 min après
la panne. Premiers gestes quand il alerte : `$compose ps prometheus alertmanager`, puis
`logs --tail=100 alertmanager` (`Notify for alerts failed` sur le récepteur `watchdog` : URL ou accès
sortant), puis l'état de l'hôte. Une alerte de la veille sans panne visible : vérifier que l'URL de
`watchdog_url` est celle du bon check. Exercice local : `deploy/scripts/watchdog-drill.sh`, preuve
[`evidence/2026-12-26-watchdog-local.md`](evidence/2026-12-26-watchdog-local.md).

## Validation des règles

Les règles et leurs tests unitaires (`deploy/observability/alerts.test.yml`) se vérifient avec
`promtool`, dans l'image Prometheus de la Compose (job CI `operations`, qui vérifie aussi
`alertmanager.yml` et ses routes avec `amtool`) :

```sh
promtool() {
  docker run --rm --entrypoint /bin/promtool -v "$PWD/deploy/observability:/etc/prometheus:ro" \
    prom/prometheus:v3.13.7@sha256:51c6c8c4b7866c76507995b1a16559e32ea8e96a75f77aba60d681ff40a973b9 "$@"
}
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/alerts.yml
promtool test rules /etc/prometheus/alerts.test.yml
docker run --rm --entrypoint amtool -v "$PWD/deploy/observability:/etc/alertmanager:ro" \
  prom/alertmanager:v0.35.1@sha256:4e3d029e69c7f61dd53a2b31a3dc427a2b81736cffca185c0854075e07969e36 \
  check-config /etc/alertmanager/alertmanager.yml
```

En production, l'état courant se lit depuis l'hôte sans rien publier :
`$compose exec prometheus wget -qO- http://localhost:9090/api/v1/alerts` (alertes) ou
`.../api/v1/targets` (cibles `up`), `$compose exec alertmanager amtool alert query
--alertmanager.url=http://localhost:9093` (alertes reçues, silences).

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
(SEC-11) : il faut recréer l'invitation ou refaire la demande de reset. La page `/admin` liste les
derniers échecs avec le destinataire masqué (`a•••@example.com`, `jobs.recipient_hint`, NTAUTH-144)
pour retrouver la personne concernée.

## Sauvegardes

`NTAuthBackupMissing` : aucune sauvegarde réussie depuis 26 h, ou métrique
`ntauth_backup_last_success_timestamp_seconds` absente (timer non installé, `BACKUP_METRICS_FILE`
non défini ou hors de `NODE_EXPORTER_TEXTFILE_DIR`, service `node-exporter` arrêté). `systemctl status ntauth-backup.timer`, puis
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
