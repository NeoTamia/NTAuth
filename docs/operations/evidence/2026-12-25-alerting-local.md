# Exercice d'alerte local, 2026-12-25 (NTAUTH-142)

Première chaîne d'alerte complète consignée : Prometheus et Alertmanager de `compose.production.yaml`,
notifications ntfy reçues puis résolues pour deux pannes simulées. Faite en local ; à refaire sur le
VPS avec le vrai topic et le téléphone d'astreinte (`docs/v2/mise-en-production.md`, 4.6).

## Conditions

- Script : `deploy/scripts/alerting-drill.sh`, projet Compose jetable `ntauth-t142-alerting`, proxy sur
  `127.0.0.1:58843`. Il empile `compose.production.yaml`, `deploy/smoke/compose.smoke.yaml` (images
  construites localement, secrets jetables) et `deploy/smoke/compose.alerting.yaml`.
- Versions : Prometheus 3.13.7 (LTS), Alertmanager 0.35.1, node exporter 1.13.1, ntfy 2.39.0, images
  épinglées par digest ; Docker 29.10.1, Compose 5.8.1, OpenSSL 4.1.1.
- Récepteur : un serveur ntfy jetable dans le projet de test uniquement (jamais dans la Compose de
  production), contrôle d'accès actif (`auth-default-access: deny-all`), servi en HTTPS par un
  certificat d'une CA jetable (OpenSSL, P-256, 1 jour) à laquelle seul l'Alertmanager du test fait
  confiance (`SSL_CERT_FILE`). Un compte `alertmanager` en écriture seule sur un topic aléatoire
  `ntauth-drill-<16 hex>`, dont le jeton devient le secret `ntfy_token`, et un compte `phone` en
  lecture seule qui relève les notifications (`/<topic>/json?poll=1`). La configuration
  `deploy/observability/alertmanager.yml` est celle de la production, sans modification.
- Règles : copie de `alerts.yml` dont les `for` sont ramenés à 1 min (expressions, étiquettes et
  annotations inchangées) ; les durées réelles (2 min pour l'API, 30 min pour la sauvegarde) sont
  couvertes par `alerts.test.yml` (`promtool test rules`).
- Nook : un alias HTTPS `ntfy-t142.ntauth.localhost` a d'abord servi de récepteur. Depuis un conteneur,
  le Caddy de Nook n'est pas joignable par `host-gateway` sur ce poste (connexion impossible) :
  Alertmanager réessayait en silence. ntfy sert donc son propre TLS sur le réseau `egress`, ce qui
  garde le même chemin qu'en production (HTTPS sortant, jeton Bearer) sans dépendre du pare-feu de
  l'hôte.

## Commande

```sh
DRILL_PROJECT=ntauth-t142-alerting deploy/scripts/alerting-drill.sh
```

## Déroulé (UTC)

| Heure    | Action ou notification reçue                                      |
| -------- | ----------------------------------------------------------------- |
| 19:20:27 | stack démarrée, métrique de sauvegarde jamais écrite              |
| 19:20:27 | `docker compose stop api`                                         |
| 19:22:07 | reçu `Alert: NTAuthApiDown` et `Alert: NTAuthBackupMissing`       |
| 19:22:08 | `docker compose start api`, métrique de sauvegarde fraîche        |
| 19:27:08 | reçu `Resolved: NTAuthApiDown` et `Resolved: NTAuthBackupMissing` |
| 19:27:08 | métrique de sauvegarde vieille de 27 h                            |
| 19:29:09 | reçu `Alert: NTAuthBackupMissing`                                 |
| 19:29:09 | métrique de sauvegarde fraîche                                    |
| 19:34:10 | reçu `Resolved: NTAuthBackupMissing`                              |

Compteurs d'Alertmanager à la fin : 6 notifications webhook, 0 en échec. Délais observés : environ
1 min 40 entre la panne et la notification (collecte de 15 s, évaluation de 30 s, `for` de 1 min,
`group_wait` de 30 s) ; la résolution part au tour suivant du groupe (`group_interval` de 5 min). En
production, ajouter le `for` réel : 3 min environ pour l'API, 30 min pour la sauvegarde.

## Notifications reçues

Texte relevé par le compte `phone`, tel que ntfy le pousse (heure de réception, priorité, tags, puis
titre et corps). Priorité 4 (`high`) : les deux alertes sont `critical`.

```text
19:22:05 priority=4 tags=ntauth
🚨 Alert: NTAuthApiDown
Status: Firing
Receiver: ntfy-critical
Alert: NTAuthApiDown
Instance: api:8080
Severity: critical
Starts at: 2026-12-25T19:21:35.515Z

Summary: The NTAuth API does not answer its metrics endpoint
Source: http://prometheus:9090/graph?g0.expr=up%7Bjob%3D%22ntauth-api%22%7D+%3D%3D+0&g0.tab=1

19:22:05 priority=4 tags=ntauth
🚨 Alert: NTAuthBackupMissing
Status: Firing
Receiver: ntfy-critical
Alert: NTAuthBackupMissing
Instance: <no value>
Severity: critical
Starts at: 2026-12-25T19:21:35.515Z

Summary: No successful database backup for more than 26 hours
Source: http://prometheus:9090/graph?g0.expr=time%28%29+-+max%28ntauth_backup_last_success_timestamp_seconds%29+%3E+26+%2A+3600+or+absent%28ntauth_backup_last_success_timestamp_seconds%29&g0.tab=1

19:27:05 priority=4 tags=ntauth
✅ Resolved: NTAuthApiDown
Status: Resolved
Receiver: ntfy-critical
Alert: NTAuthApiDown
Instance: api:8080
Severity: critical
Starts at: 2026-12-25T19:21:35.515Z
Ends at: 2026-12-25T19:22:35.515Z
Summary: The NTAuth API does not answer its metrics endpoint
Source: http://prometheus:9090/graph?g0.expr=up%7Bjob%3D%22ntauth-api%22%7D+%3D%3D+0&g0.tab=1

19:27:05 priority=4 tags=ntauth
✅ Resolved: NTAuthBackupMissing
Status: Resolved
Receiver: ntfy-critical
Alert: NTAuthBackupMissing
Instance: <no value>
Severity: critical
Starts at: 2026-12-25T19:21:35.515Z
Ends at: 2026-12-25T19:22:35.515Z
Summary: No successful database backup for more than 26 hours
Source: http://prometheus:9090/graph?g0.expr=time%28%29+-+max%28ntauth_backup_last_success_timestamp_seconds%29+%3E+26+%2A+3600+or+absent%28ntauth_backup_last_success_timestamp_seconds%29&g0.tab=1

19:29:05 priority=4 tags=ntauth
🚨 Alert: NTAuthBackupMissing
Status: Firing
Receiver: ntfy-critical
Alert: NTAuthBackupMissing
Instance: <no value>
Severity: critical
Starts at: 2026-12-25T19:28:35.515Z

Summary: No successful database backup for more than 26 hours
Source: http://prometheus:9090/graph?g0.expr=time%28%29+-+max%28ntauth_backup_last_success_timestamp_seconds%29+%3E+26+%2A+3600+or+absent%28ntauth_backup_last_success_timestamp_seconds%29&g0.tab=1

19:34:05 priority=4 tags=ntauth
✅ Resolved: NTAuthBackupMissing
Status: Resolved
Receiver: ntfy-critical
Alert: NTAuthBackupMissing
Instance: <no value>
Severity: critical
Starts at: 2026-12-25T19:28:35.515Z
Ends at: 2026-12-25T19:29:35.515Z
Summary: No successful database backup for more than 26 hours
Source: http://prometheus:9090/graph?g0.expr=time%28%29+-+max%28ntauth_backup_last_success_timestamp_seconds%29+%3E+26+%2A+3600+or+absent%28ntauth_backup_last_success_timestamp_seconds%29&g0.tab=1

```

## Lecture

- Les quatre informations demandées pour un téléphone sont dans chaque notification : nom de
  l'alerte (titre), état (`Alert` ou `Resolved`, et `Status`), sévérité, résumé.
- Bruit du template intégré de ntfy, accepté pour rester sur son intégration officielle : `Receiver`,
  `Instance: <no value>` pour l'alerte de sauvegarde (son expression agrège les étiquettes) et le lien
  `Source`, interne (`http://prometheus:9090`, jamais routé).
- Les deux formes de `NTAuthBackupMissing` déclenchent bien : métrique absente et métrique trop vieille.
- Le routage `warning` (priorité normale) n'a pas été déclenché ici : il est vérifié par
  `amtool config routes test` dans le job CI `operations`.
- Reste à faire sur le VPS : le vrai topic (ntfy.sh ou auto-hébergé) reçu sur le téléphone
  d'astreinte, avec les durées `for` réelles.
