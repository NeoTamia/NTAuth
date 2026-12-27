# Exercice de déploiement et de retour arrière, 2026-12-26 (NTAUTH-110, 113)

Premier exercice N-1 → N → N-1 consigné, fait en local avec `deploy/scripts/rollback-drill.sh`, qui
pilote `deploy/scripts/deploy.sh` et `preflight.sh` tels qu'ils tourneront sur le VPS. À rejouer sur
le staging avec les images signées de GHCR (sans `PREFLIGHT_SKIP_SIGNATURES`), puis avant chaque
release qui apporte une migration ([`../migrations.md`](../migrations.md)).

## Conditions

- Deux commits successifs de `rewrite/v2` (premier parent) :
  - **N-1** `c0378d3` (fusion NTAUTH-142), cinq migrations, jusqu'à
    `20261225173440_client_tokens_valid_after` ;
  - **N** `9f80e57` (fusion NTAUTH-144), qui ajoute `20261226111648_job_recipient_hint` (colonne
    `jobs.recipient_hint` et contrainte `CHECK`).
- Images `api`, `worker` et `web` de chaque commit construites par `docker/Dockerfile` depuis
  `git archive <commit>` (cache BuildKit déjà chaud : 3 à 5 s par commit), poussées dans un registre
  jetable (`registry:3`, épinglé par digest) sur `127.0.0.1:58955` : `compose.production.yaml`
  référence donc de vrais digests `sha256:` et `deploy.sh` fait un vrai `pull`.
- `compose.production.yaml` du commit de l'exercice, plus `deploy/smoke/compose.drill.yaml`
  (secrets d'un dossier temporaire, worker sur le réseau Mailpit partagé), projet
  `ntauth-t110-drill`, Caddy en CA interne sur `127.0.0.1:58943`. `NODE_ENV=production` dans les
  conteneurs, `NTAUTH_ENVIRONMENT=local` pour le préflight, qui saute donc cosign
  (`PREFLIGHT_SKIP_SIGNATURES=yes`, images locales non signées).
- Secrets jetables aux droits de production : dossier `0700`, fichiers `0600` (uid 1000),
  `ntfy_url`, `ntfy_token` et `watchdog_url` en `0640` groupe 65534. Clé GPG jetable pour les
  sauvegardes de `deploy.sh`.
- Docker 29.10.1, PostgreSQL 18.4, poste de développement (i7-13700HX, 24 processeurs logiques,
  SSD NVMe). Tout a été supprimé à la fin (projet, volumes, registre, images, dossier temporaire).

## Déroulé

1. **N-1 sur base vide** : `deploy.sh` (préflight, copie de `production.env`, pas de sauvegarde
   sur base vide, `up --wait`, vérifications ; JWKS sauté avant P1), puis P1 (`bootstrap-admin`,
   `seed-ntscout`), une connexion de l'administrateur et une demande de réinitialisation de mot de
   passe (un job email écrit par l'API N-1, réclamé par le worker N-1).
2. **N** : digests de N dans `production.env`, `deploy.sh` (sauvegarde chiffrée, puis l'API N
   applique `job_recipient_hint` au démarrage). Connexion, job email : il porte un destinataire
   masqué (`recipient_hint` non nul).
3. **Retour à N-1 par les digests, sans `down.sql`** : la dernière release réussie aux autres digests
   (celle de l'étape 1, lue dans `deploy/releases/history`) recopiée en `production.env`, puis
   `deploy.sh`. L'API N-1 démarre sur le schéma N sans rien appliquer : le migrateur ignore la
   migration qu'il ne connaît pas. Le schéma reste N (`max(name)` de `drizzle.__drizzle_migrations`
   et colonne `recipient_hint` présents). Connexion, job email écrit par N-1 (sans destinataire
   masqué, `null` accepté par la contrainte), worker N-1 qui réclame tous les jobs, y compris celui
   écrit par N ; aucune erreur de colonne (`42703`, `42P01`) dans les journaux de l'API et du worker.
4. **N à nouveau** : mêmes contrôles ; N lit sans erreur les jobs écrits par N-1.
5. **Migration qui échoue** : l'image API de N plus une migration `20261231000000_drill_failure`
   (`ALTER TABLE jobs ADD COLUMN drill_failure`, puis `SELECT 1 / 0`), poussée dans le registre.
   `deploy.sh` échoue à `up --wait`, l'API journalise `startup.failed` (`DrizzleQueryError`), la
   transaction est annulée : ni ligne dans `drizzle.__drizzle_migrations`, ni colonne
   `drill_failure`. `deploy.sh` affiche la commande de retour arrière ; exécutée telle quelle
   (`eval`), elle remet les digests de N : connexion et job email de nouveau en ordre.

Pendant les étapes 2 à 5, une sonde interroge `/.well-known/openid-configuration` à travers Caddy
toutes les 200 ms (délai 1 s) : l'indisponibilité est la plus longue suite de réponses autres que
`200`.

## Résultats

| Étape                                    | Durée de `deploy.sh` | Migrations (journal de l'API) | Indisponibilité publique |
| ---------------------------------------- | -------------------: | ----------------------------: | -----------------------: |
| 1. N-1 sur base vide                     |               24,3 s |     0,111 s (cinq migrations) |               sans objet |
| 2. N, avec migration                     |               18,0 s |       0,035 s (une migration) |  1,0 s (4 sondes ratées) |
| 3. retour à N-1 sur le schéma N          |               17,9 s |              0,022 s (aucune) |  1,0 s (4 sondes ratées) |
| 4. N à nouveau                           |               18,3 s |      aucune (non chronométré) |  1,1 s (5 sondes ratées) |
| 5. migration qui échoue, jusqu'à l'échec |                7,1 s |                         échec |                          |
| 5. retour par la commande affichée       |               11,9 s |      aucune (non chronométré) | 8,0 s (36 sondes ratées) |

Détail d'un déploiement avec migration (étape 2) : préflight 0,5 s, `pull` 2,7 s, PostgreSQL et
Redis 0,7 s, sauvegarde 0,4 s, `up --wait` 13,2 s, vérifications 0,6 s. `up --wait` attend surtout
les healthchecks (intervalle 10 s) : l'API elle-même ne coupe le service qu'une seconde environ.
`deploy.sh` a vérifié à chaque fois l'issuer exact, le JWKS non vide, `/metrics`, `/api/metrics`,
`/health`, `/api/health`, `/ready` et `/api/ready` en `404` à travers Caddy, `/ready` de l'API et du
worker en interne.

Historique écrit par `deploy.sh` (`deploy/releases/history`, digests abrégés) :

```text
20261226T131244Z production-20261226T131244Z.env ok     api=sha256:417d8afb… schema=20261225173440_client_tokens_valid_after
20261226T131310Z production-20261226T131310Z.env ok     api=sha256:97e17f9a… schema=20261226111648_job_recipient_hint
20261226T131332Z production-20261226T131332Z.env ok     api=sha256:417d8afb… schema=20261226111648_job_recipient_hint
20261226T131351Z production-20261226T131351Z.env ok     api=sha256:97e17f9a… schema=20261226111648_job_recipient_hint
20261226T131411Z production-20261226T131411Z.env failed api=sha256:6c07a5d4… schema=unknown
20261226T131419Z production-20261226T131419Z.env ok     api=sha256:97e17f9a… schema=20261226111648_job_recipient_hint
```

## Durées des migrations

Chaque `migration.sql`, puis chaque `down.sql` de la plus récente à la plus ancienne, sur un
PostgreSQL 18.4 jetable (2 CPU, 1 Go) peuplé après les deux premières migrations : 100 000
utilisateurs, 1 000 clients OAuth (333 désactivés), 100 000 révocations `jti`, 200 000 jobs. Temps
serveur (`\timing` de `psql`), une transaction par fichier :

| Migration                   | `migration.sql` | `down.sql` |
| --------------------------- | --------------: | ---------: |
| `init` (base vide)          |           62 ms |   non joué |
| `immutability_triggers`     |            2 ms |   non joué |
| `offline_revocations`       |          0,9 ms |     8,8 ms |
| `auth_generation`           |          0,9 ms |     0,8 ms |
| `client_tokens_valid_after` |          4,9 ms |     1,1 ms |
| `job_recipient_hint`        |           13 ms |     1,2 ms |

Le `down.sql` de `offline_revocations` et la contrainte de `job_recipient_hint` parcourent leur
table ; les autres ne touchent que le catalogue. Le volume réel attendu est bien moindre.

## Constats

1. **Le retour N-1 sur le schéma N fonctionne** pour `job_recipient_hint`, sans `down.sql` ; il
   repose sur le migrateur Drizzle 1.0.0-rc.6, qui compare les migrations par nom et ignore celles
   de la base absentes de l'image. Une mise à jour de Drizzle doit garder ce comportement : l'exercice
   le vérifie.
2. **Droits des secrets** : un secret en `0600` monté par Compose garde le propriétaire et les droits
   de l'hôte. Mesuré avec un fichier `0600` à l'uid 1000 : lu par les images `bun` (uid 1000) et par
   PostgreSQL et Redis (root), **refusé à Alertmanager** (`nobody`, 65534 : `Permission denied`). D'où
   `0640` groupe 65534 pour ses trois secrets, et l'exigence d'un compte de déploiement à l'uid 1000
   sur le VPS ([`deploy/README.md`](../../../deploy/README.md#premier-déploiement)).
   `smoke-production.sh` contourne ce point avec des secrets en `0644`.
3. **Une migration qui échoue coupe le service** jusqu'au retour arrière (8 s ici, commande lancée
   aussitôt) : l'ancienne API est arrêtée avant que la nouvelle migre. Sur le VPS, le temps de
   réaction de l'opérateur s'y ajoute ; `deploy.sh` donne la commande exacte.
4. Les copies de `production.env` d'un déploiement raté et du retour arrière qui le suit tombaient
   dans la même seconde et s'écrasaient : corrigé avant cet exercice (`deploy.sh` attend la seconde
   suivante).
5. Pendant un retour à N-1, les jobs email créés n'ont pas de destinataire masqué : l'administration
   de N ne l'affiche pas pour eux. Sans conséquence.

## Rejouer

```sh
docker compose -f ~/Dev/Personal/mailpit/compose.yaml up -d   # réseau mailpit
DRILL_PROJECT=ntauth-drill deploy/scripts/rollback-drill.sh c0378d3 9f80e57
```

Trois minutes environ avec le cache de build ; le script supprime tout ce qu'il a créé.
