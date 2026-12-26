# Exercice de veille externe local, 2026-12-26 (NTAUTH-143)

Preuve que l'alerte `Watchdog` atteint un dead man's switch à intervalle régulier, et que ses pings
cessent quand la chaîne d'alerte tombe. Faite en local avec un récepteur jetable ; à refaire sur le
VPS avec le vrai service (healthchecks.io, Uptime Kuma ou équivalent, au choix du propriétaire) et
son alerte réelle (`docs/v2/mise-en-production.md`, 4.6).

## Conditions

- Script : `deploy/scripts/watchdog-drill.sh`, projet Compose jetable `ntauth-t142-watchdog`. Il
  démarre seulement `prometheus` et `alertmanager` de `compose.production.yaml` (avec
  `deploy/smoke/compose.smoke.yaml`) et le récepteur de `deploy/smoke/compose.watchdog.yaml`.
- Configuration de production telle quelle : règle `Watchdog` de `alerts.yml`, route et récepteur
  `watchdog` de `alertmanager.yml` (`group_wait` 0 s, `group_interval` et `repeat_interval` 1 min,
  `send_resolved: false`), URL lue dans le secret `watchdog_url`. Aucun délai raccourci.
- Récepteur : un petit serveur Bun (image `oven/bun:1.5.0-slim` du Dockerfile, par digest) sur le
  réseau `egress`, qui enregistre l'heure de chaque `POST` sur un chemin secret aléatoire
  (`/ping/<32 hex>`, comme l'UUID d'un check healthchecks.io) et répond `404` ailleurs. En HTTP :
  le TLS sortant d'Alertmanager est déjà prouvé par
  [`2026-12-25-alerting-local.md`](2026-12-25-alerting-local.md).
- Versions : Prometheus 3.13.7, Alertmanager 0.35.1, Docker 29.10.1, Compose 5.8.1.

## Commande

```sh
DRILL_PROJECT=ntauth-t142-watchdog deploy/scripts/watchdog-drill.sh
```

## Déroulé (UTC)

| Heure    | Action ou constat                                                         |
| -------- | ------------------------------------------------------------------------- |
| 11:25:18 | Prometheus, Alertmanager et le récepteur démarrés                         |
| 11:31:36 | 4 pings reçus                                                             |
| 11:31:36 | `docker compose stop alertmanager`                                        |
| 11:35:37 | aucun ping pendant 240 s                                                  |
| 11:35:37 | `docker compose start alertmanager`                                       |
| 11:36:08 | 5e ping, 31 s après le redémarrage                                        |
| 11:36:08 | `docker compose stop prometheus`                                          |
| 11:41:09 | pings arrêtés depuis 150 s ; dernier ping à 11:38:05, 2 min après l'arrêt |
| 11:42:09 | toujours aucun ping 60 s plus tard                                        |
| 11:42:09 | `docker compose start prometheus`                                         |
| 11:42:40 | 7e ping, 31 s après le redémarrage                                        |

Pings enregistrés par le récepteur :

```text
2026-12-26T11:25:35.518Z
2026-12-26T11:27:35.525Z
2026-12-26T11:29:35.528Z
2026-12-26T11:31:35.529Z
2026-12-26T11:36:05.519Z
2026-12-26T11:38:05.520Z
2026-12-26T11:42:35.519Z
```

## Lecture

- Un ping toutes les 2 min tant que tout va bien (et non toutes les minutes) : le `repeat_interval`
  de 1 min n'est vérifié qu'à chaque tour de groupe de 1 min, donc il est atteint un tour sur deux.
  D'où le réglage conseillé du service externe : période de 2 min, tolérance de 5 min.
- Alertmanager arrêté : plus aucun ping, immédiatement. Prometheus arrêté : un dernier ping
  2 min après l'arrêt, le temps qu'Alertmanager laisse expirer l'alerte non renouvelée (4 min au plus),
  puis plus rien. Dans les deux cas, un service réglé comme ci-dessus alerte en 7 à 11 min.
- Au redémarrage, les pings reprennent en 31 s, sans action.
- Aucune notification `Watchdog` n'arrive sur ntfy : la route `watchdog` passe avant les autres
  (`amtool config routes test` dans le job CI `operations`). Vérifié aussi en relançant
  `alerting-drill.sh` avec cette configuration le même jour : les 6 notifications ntfy attendues,
  aucune `Watchdog`.
- Reste à faire sur le VPS : le check réel hors du VPS, son canal d'alerte (indépendant de NTAuth et
  de son ntfy), et un arrêt d'Alertmanager qui le fait alerter.
