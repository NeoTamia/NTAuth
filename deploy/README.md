# Déploiement de NTAuth v2

## Images

`docker/Dockerfile` construit trois cibles depuis la racine du dépôt : `api` (avec les commandes
opérateur `cli/bootstrap-admin.js`, `cli/seed-ntscout.js`, `cli/reset-mfa.js`,
`cli/secret-rotated.js` et les migrations), `worker` et `web`. Toutes tournent avec l'utilisateur
non privilégié `bun`, sur un système de fichiers en lecture seule. Le workflow OCI publie les
images, signées par cosign avec leur SBOM attesté ; le déploiement les référence par digest, vérifié
avant usage (`docs/operations/releases.md`).

Deux variantes pour Coolify (voir [Coolify](#coolify)) : `api-infisical` et `worker-infisical`,
publiées sous `ntauth-api-infisical` et `ntauth-worker-infisical` par les mêmes tags de release et
signées de la même façon. Ce sont les images `api` et `worker` plus la CLI Infisical 0.46.4 (archive
de la release, empreinte SHA-256 épinglée dans le Dockerfile) et `docker/infisical-entrypoint.sh`,
qui charge les secrets au démarrage. Les cibles sans Infisical restent le défaut (smoke, E2E,
déploiement par fichiers). Le web n'a aucun secret (`NUXT_API_BASE_URL` et `NUXT_PUBLIC_ORIGIN`
seulement) : pas de variante.

`docker/Dockerfile.dev` construit l'image de développement de `compose.yaml` (code monté en volume).

## Topologie de production (`compose.production.yaml`)

| Service             | Réseaux                                            | Rôle                                                        |
| ------------------- | -------------------------------------------------- | ----------------------------------------------------------- |
| `proxy` (Caddy)     | `edge` (adresse fixe `10.89.0.2`), ports 80 et 443 | seule entrée publique, TLS, routage SEC-33                  |
| `web` (Nuxt)        | `edge`                                             | pages, appelle l'API en interne pour le rendu serveur       |
| `api`               | `edge`, `data`                                     | `/api/*`, `/.well-known/*` ; migrations au démarrage        |
| `worker`            | `data`, `egress`                                   | outbox email, purges, rechiffrement                         |
| `postgres`, `redis` | `data` (interne, sans accès extérieur)             | données ; Redis sans persistance, protégé par mot de passe  |
| `prometheus`        | `data`                                             | collecte `api`, `worker`, `node-exporter`, évalue alertes   |
| `alertmanager`      | `data`, `egress`                                   | envoie les alertes au topic ntfy (accès sortant)            |
| `node-exporter`     | `data`                                             | collecteur textfile seul : métrique de sauvegarde de l'hôte |

Le proxy (`deploy/caddy/Caddyfile`) envoie `/api/*` et `/.well-known/*` à l'API et le reste à Nuxt,
refuse `/metrics`, `/health` et `/ready` (`404`), écrase `X-Forwarded-For`, `-Proto` et `-Host`, ajoute
HSTS et retire `Server`. Prometheus, Alertmanager et le node exporter ne publient aucun port et ne
sont pas routés par Caddy (SEC-33) ; Alertmanager rejoint `egress` pour joindre ntfy et la veille
externe, comme le worker pour le SMTP. Les trois tournent sans privilège (`nobody`), système de fichiers en lecture seule,
données dans les volumes `prometheus-data` (rétention 15 jours ou 1 Go, au premier atteint :
`PROMETHEUS_RETENTION_TIME`, `PROMETHEUS_RETENTION_SIZE`) et `alertmanager-data` (silences et journal
des notifications, 5 jours). L'API ne lit `X-Forwarded-For` que depuis l'adresse du proxy
(`TRUSTED_PROXY_CIDRS=10.89.0.2/32`, SEC-32). L'issuer vaut `https://$NTAUTH_DOMAIN/api/auth`
quelle que soit la requête (SEC-01).

Taille des bodies (V2-NV1) : Caddy coupe tout body au-delà de 1 Mio (`request_body max_size`, `413`),
y compris un body chunked ou HTTP/2 sans longueur, que Caddy transmettrait sinon tel quel ; Nuxt
derrière le catch-all ne reçoit donc jamais plus. L'API a le même plafond (`maxRequestBodySize`), puis
une limite par route avant tout rate limit : 16 Kio pour les routes dont le sujet est lu dans le body
(connexion, mot de passe oublié, reset, invitations, `oauth2/token`), 256 Kio pour les policies,
64 Kio ailleurs. Au-delà, l'API répond `413 PAYLOAD_TOO_LARGE` (RFC 9457).

Dimensionnement : `cpus: 2` pour `api` et pour `postgres` (décision du 2026-12-26), les autres services
entre 0,1 et 0,75 CPU, soit environ 7 CPU de plafonds cumulés. **Le VPS doit avoir au moins 4 vCPU.**
À ces limites, la mesure locale à travers la stack tient les seuils SEC-16 à 10 et 25 VU, et
échoue de justesse à 50 VU sur `effective-policies` en cache chaud
([`2026-12-25-load-local-stack.md`](../docs/operations/evidence/2026-12-25-load-local-stack.md)). La
mesure de référence reste celle du VPS (NTAUTH-125).

## Premier déploiement

1. `cp deploy/production.env.example deploy/production.env` (`chmod 0600`), renseigner les digests
   (vérifiés par `deploy/scripts/preflight.sh`, voir 3), le domaine, l'email ACME et le SMTP ; garder
   `NTAUTH_ENVIRONMENT=production`. Le worker exige TLS : STARTTLS obligatoire sur 587, ou
   `SMTP_SECURE=true` pour le TLS implicite sur 465 (TLS 1.2 minimum). Un relais qui n'annonce pas
   STARTTLS fait échouer l'envoi avant l'authentification (`jobs.last_error_code = SMTP_TLS`, job réessayé).
   `SMTP_ALLOW_INSECURE=true` (SMTP en clair) n'existe que pour le Mailpit de développement et de
   test : le worker refuse de démarrer avec sous `NODE_ENV=production`.
2. Créer `deploy/secrets/` (`chmod 700`, au compte de déploiement), un fichier par secret, écrit avec
   `printf '%s'` (sans retour à la ligne final), lisible par le conteneur qui le lit :

   | Fichier                | Contenu                                                 | Lu par (utilisateur)  | Droits               |
   | ---------------------- | ------------------------------------------------------- | --------------------- | -------------------- |
   | `postgres_password`    | `openssl rand -hex 24`                                  | postgres (root)       | `0600`               |
   | `database_url`         | `postgres://ntauth:<mot de passe>@postgres:5432/ntauth` | api, worker (`bun`)   | `0600`, uid 1000     |
   | `redis_password`       | `openssl rand -hex 24`                                  | redis (root)          | `0600`               |
   | `redis_url`            | `redis://:<mot de passe>@redis:6379`                    | api (`bun`)           | `0600`, uid 1000     |
   | `better_auth_secrets`  | `1:<openssl rand -base64 32>`                           | api (`bun`)           | `0600`, uid 1000     |
   | `data_encryption_keys` | `v1:<openssl rand -base64 32>`                          | api, worker (`bun`)   | `0600`, uid 1000     |
   | `smtp_password`        | mot de passe SMTP (vide si aucun)                       | worker (`bun`)        | `0600`, uid 1000     |
   | `ntfy_url`             | URL du topic d'alerte, `https://<serveur ntfy>/<topic>` | alertmanager (nobody) | `0640`, groupe 65534 |
   | `ntfy_token`           | jeton d'accès ntfy (`tk_...`) du compte qui publie      | alertmanager (nobody) | `0640`, groupe 65534 |
   | `watchdog_url`         | URL de ping de la veille externe (NTAUTH-143)           | alertmanager (nobody) | `0640`, groupe 65534 |

   Compose monte chaque fichier tel quel (propriétaire et droits de l'hôte) : un fichier `0600`
   n'est lisible que par son propriétaire et par root. Les images `api` et `worker` lisent en `bun`
   (uid 1000) : **le compte de déploiement doit avoir l'uid 1000**, sinon l'API ne lit pas ses
   secrets. Alertmanager lit en `nobody` (65534) : `sudo chgrp 65534 deploy/secrets/{ntfy_url,ntfy_token,watchdog_url}`
   et `chmod 0640`. Le dossier `0700` empêche tout autre compte de l'hôte d'y accéder. Mesuré le
   2026-12-26 ([preuve](../docs/operations/evidence/2026-12-26-deploy-rollback-local.md)) ;
   `preflight.sh` vérifie ces droits.

   Sauvegarder ces fichiers dans un coffre : sans eux, les données chiffrées d'une sauvegarde sont
   illisibles. Ne jamais définir `BETTER_AUTH_SECRET` (singulier) : l'API refuse de démarrer.

   Serveur ntfy des alertes (`docs/operations/alerts.md#notifications`, décision du 2026-12-26) :
   **ntfy auto-hébergé, hors du VPS de NTAuth**, sinon il tomberait avec lui. Sur ce serveur :
   - `auth-file` défini et `auth-default-access: deny-all` (aucun accès anonyme), derrière HTTPS ;
   - un topic au nom long et aléatoire (`ntauth-alerts-$(openssl rand -hex 12)`), qui ne sert qu'à
     NTAuth ;
   - un compte en écriture seule sur ce topic, et son jeton : `ntfy user add ntauth-alerts`,
     `ntfy access ntauth-alerts <topic> write-only`, `ntfy token add ntauth-alerts` ;
   - un autre compte, en lecture seule sur ce topic (`read-only`), pour le téléphone d'astreinte.

   `printf '%s' 'https://ntfy.example.com/<topic>' > deploy/secrets/ntfy_url` et
   `printf '%s' 'tk_...' > deploy/secrets/ntfy_token`, sans retour à la ligne. Un jeton ntfy donne
   tous les droits de son compte : d'où le compte dédié, limité à l'écriture sur ce seul topic.

   Si le propriétaire passe à Apprise (envisagé, non retenu) : une API Apprise, elle aussi hors du
   VPS, avec les destinations dans sa configuration ; Alertmanager poste sur
   `https://<apprise>/notify/<clé>` par un `webhook_configs` dont le `payload` (Alertmanager 0.35)
   met en forme `title` et `body` ; `ntfy_url` devient l'URL de cette clé, et l'en-tête
   `X-Template` de ntfy disparaît.

   Veille externe (NTAUTH-143, `docs/operations/alerts.md#veille-externe`) : un dead man's switch
   hors du VPS (moniteur « push » d'Uptime Kuma auto-hébergé sur une autre machine, choix du
   propriétaire du 2026-12-26), qui prévient par un canal indépendant de NTAuth quand les pings cessent. Régler la
   vérification sur une période de 2 min et une tolérance de 5 min, puis
   `printf '%s' 'https://hc-ping.com/<uuid>' > deploy/secrets/watchdog_url` (l'URL est le secret).

   Répertoire du collecteur textfile, lu par le service `node-exporter` (il doit exister avant le
   démarrage, Docker ne le crée pas) et écrit par la sauvegarde (`docs/operations/backups.md`) :
   `sudo install -d -m 0755 -o ntauth -g ntauth /var/lib/node_exporter/textfile_collector`. Un autre
   chemin se donne par `NODE_EXPORTER_TEXTFILE_DIR` dans `deploy/production.env`, avec le même
   `BACKUP_METRICS_FILE` dans `/etc/ntauth/backup.env`.

3. Démarrer avec `deploy/scripts/deploy.sh` (voir [Mises à jour](#mises-à-jour-et-retour-arrière)) :

   ```sh
   CONFIRM_DEPLOY=yes BACKUP_GPG_RECIPIENT=<clé> deploy/scripts/deploy.sh
   compose="docker compose --env-file deploy/production.env -f compose.production.yaml"
   ```

   Sur une base vide il ne sauvegarde rien et ne vérifie pas encore le JWKS (la première clé vient
   de P1, juste après). `preflight.sh` seul se lance aussi à la main, avant de déployer.

4. P1, une seule fois : premier administrateur et première clé de signature (SEC-35), puis le
   client NTScout.

   ```sh
   $compose exec api sh -c 'umask 077; cat > /tmp/admin-password'   # coller le mot de passe, Ctrl-D
   $compose exec -e NTAUTH_BOOTSTRAP_ADMIN_EMAIL=admin@example.com -e NTAUTH_BOOTSTRAP_ADMIN_NAME="Admin" \
     -e NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE=/tmp/admin-password api bun cli/bootstrap-admin.js
   $compose exec api rm /tmp/admin-password
   $compose exec -e DATABASE_URL_FILE=/run/secrets/database_url \
     -e NTSCOUT_REDIRECT_URIS -e NTSCOUT_POST_LOGOUT_REDIRECT_URIS api bun cli/seed-ntscout.js
   ```

   L'administrateur se connecte sur `https://$NTAUTH_DOMAIN/sign-in` et enrôle son TOTP (P2).

5. Vérifier : `curl -s https://$NTAUTH_DOMAIN/.well-known/openid-configuration` (issuer exact),
   `curl -o /dev/null -w '%{http_code}' https://$NTAUTH_DOMAIN/metrics` (`404`), les cibles
   Prometheus (`$compose exec prometheus wget -qO- http://localhost:9090/api/v1/targets`, trois
   `"health":"up"`), puis une alerte réelle : `$compose stop api`, attendre la notification
   `NTAuthApiDown` sur le téléphone (3 min environ), `$compose start api`, attendre `Resolved`.
   Tant que la première sauvegarde n'a pas tourné, `NTAuthBackupMissing` se déclenche au bout de
   30 min : c'est attendu (`docs/operations/backups.md`). Le service de veille externe doit montrer
   un ping toutes les 2 min ; `$compose stop alertmanager` doit le faire alerter après sa
   tolérance, puis `$compose start alertmanager`.

Un administrateur seul qui a perdu son appareil TOTP : `$compose exec -e DATABASE_URL_FILE=/run/secrets/database_url
-e DATA_ENCRYPTION_KEYS_FILE=/run/secrets/data_encryption_keys api bun cli/reset-mfa.js --email <email>`
(audité `mfa.reset`, acteur `system`).

## Mises à jour et retour arrière

Remplacer les trois digests dans `deploy/production.env`, lire la fiche de chaque nouvelle migration
([`docs/operations/migrations.md`](../docs/operations/migrations.md)), puis :

```sh
CONFIRM_DEPLOY=yes BACKUP_GPG_RECIPIENT=<clé> BACKUP_METRICS_FILE=<fichier .prom> deploy/scripts/deploy.sh
```

Le script, dans l'ordre :

1. `preflight.sh` : les trois variables sont des digests `sha256:` complets ; la signature cosign
   et l'attestation SBOM de chaque digest sont valides pour l'identité du workflow `oci.yaml` d'un
   tag de release (`docs/operations/releases.md`) ; secrets présents, non vides (sauf
   `smtp_password`), sans retour à la ligne final, droits ci-dessus ; `BETTER_AUTH_SECRET` et
   `SMTP_ALLOW_INSECURE` absents ; `CADDY_TLS` différent de `internal` ; dossier du node exporter ;
   4 Gio libres (`PREFLIGHT_MIN_FREE_MB`) pour Docker et les sauvegardes ; Compose valide, toutes ses
   images épinglées par digest. Il signale tous les problèmes, sans afficher de secret, et sort en
   erreur. `PREFLIGHT_SKIP_SIGNATURES=yes` saute cosign pour des images construites localement : il
   est refusé quand `NTAUTH_ENVIRONMENT` (absent : `production`) ou `NODE_ENV` vaut `production` ;
2. copie datée `0600` de `production.env` dans `deploy/releases/` et ligne dans
   `deploy/releases/history` (résultat, digest de l'API, dernière migration) ;
3. `pull` de toutes les images, puis PostgreSQL et Redis seuls ;
4. sauvegarde chiffrée (`backup-postgres.sh`) avant tout démarrage d'API sur une base non vide,
   puisque l'API applique ses migrations en démarrant ;
5. `up -d --wait` (`DEPLOY_WAIT_TIMEOUT`, 240 s) ;
6. vérifications : issuer exact de `openid-configuration`, JWKS non vide, `/metrics`, `/health` et
   `/ready` (et leurs variantes `/api/...`) en `404` à travers Caddy, `/ready` de l'API et du worker
   en interne. Le domaine doit résoudre vers le VPS depuis le VPS lui-même ; sinon
   `DEPLOY_RESOLVE=127.0.0.1`.

En cas d'échec, il affiche la commande exacte de retour arrière : remettre la dernière release
réussie aux autres digests, puis relancer `deploy.sh`. Le retour arrière ne défait aucune migration :
la version précédente tourne sur le nouveau schéma (règles expand/contract, mesuré localement le
2026-12-26). Un `down.sql` n'est qu'un recours exceptionnel, après sauvegarde, selon la fiche de la
migration. Ne jamais supprimer le volume `postgres-data`. Indisponibilité mesurée localement : environ
1 s par déploiement (remplacement des conteneurs), plus la durée des migrations.

## Coolify

Décision du propriétaire (2026-12-26) : les projets NeoTamia se déploient avec Coolify, puis avec
NTAcorn, et leurs secrets viennent d'Infisical (`infisical run`). `deploy.sh` reste le runbook d'un
déploiement sans Coolify ; essai local complet et mesures :
[`2026-12-26-coolify-infisical-local.md`](../docs/operations/evidence/2026-12-26-coolify-infisical-local.md).

### Principe

- **Une ressource Docker Compose en mode Raw**, avec `compose.coolify.yaml`. Ce fichier est généré par
  `deploy/coolify/render.sh` depuis `compose.production.yaml` et `deploy/coolify/compose.override.yaml`
  (la CI vérifie qu'il est à jour) : ne jamais l'éditer à la main. Le mode Raw est exigé. En mode
  normal, Coolify (v4.7.13, lu dans son code) ajoute son réseau de ressource à **chaque** service
  (PostgreSQL et Redis sortiraient du réseau interne `data`) et `env_file: .env` à chaque service
  (chaque conteneur recevrait toutes les variables, dont les identifiants Infisical). En mode Raw, il
  ne touche pas au fichier : il crée seulement le réseau de la ressource (nommé d'après son UUID) et y
  connecte son proxy.
- **Le Caddy de NTAuth reste derrière celui de Coolify**, sans port publié, seul service sur le réseau
  de la ressource (`EDGE_NETWORK`). Le Caddy de Coolify termine TLS (ACME) et lui envoie tout, par
  les labels `caddy`, `caddy.reverse_proxy` et `caddy_ingress_network` (même convention que
  l'`acorn-caddy` de NTAcorn). Le routage SEC-33, la limite de body de 1 Mio, HSTS et les en-têtes
  restent dans `deploy/caddy/routes.caddy`, partagé avec le Caddyfile de production : un seul fichier,
  testé par le smoke et par l'essai. Les exprimer en labels Coolify aurait dupliqué ces règles et mis
  l'API et le web sur le réseau du proxy de Coolify.
- **`X-Forwarded-For` (SEC-32)** : le Caddy de Coolify remplace l'en-tête par le client qu'il voit
  (comportement de Caddy pour un client non fiable). Le Caddy de NTAuth (`deploy/caddy/Caddyfile.coolify`)
  ne fait confiance qu'au sous-réseau du réseau de la ressource, qu'il lit sur sa propre interface au
  démarrage (`EDGE_PROXY_CIDRS` pour l'imposer), et transmet `{client_ip}` à l'API, qui ne lit
  l'en-tête que depuis lui (`10.89.0.2`). Issuer fixe (SEC-01) inchangé : `AUTH_BASE_URL`.
- **Secrets** :

  | Secret                                       | Où                                             | Lu par                                                                 |
  | -------------------------------------------- | ---------------------------------------------- | ---------------------------------------------------------------------- |
  | `DATA_ENCRYPTION_KEYS`                       | Infisical, projet `ntauth-shared`, `prod`, `/` | api, worker (variable de processus)                                    |
  | `BETTER_AUTH_SECRETS`                        | Infisical, projet `ntauth-api`                 | api                                                                    |
  | `SMTP_PASSWORD`                              | Infisical, projet `ntauth-worker`              | worker                                                                 |
  | `POSTGRES_PASSWORD`, `REDIS_PASSWORD`        | variables verrouillées de la ressource Coolify | postgres, redis ; `DATABASE_URL`, `REDIS_URL` composées par la Compose |
  | `NTFY_URL`, `NTFY_TOKEN`, `WATCHDOG_URL`     | variables verrouillées de la ressource Coolify | alertmanager (fichiers sur un tmpfs à lui)                             |
  | identifiants Universal Auth (deux identités) | variables verrouillées de la ressource Coolify | entrypoint de api et worker                                            |

  PostgreSQL, Redis, Prometheus, Alertmanager et Caddy n'ont pas de CLI Infisical. Leurs secrets
  restent dans Coolify pour une seconde raison : ni la base ni les alertes ne doivent dépendre de la
  disponibilité d'Infisical (une API qui ne redémarre pas doit encore pouvoir alerter). Alertmanager
  lit `url_file` et `credentials_file` **à chaque notification** (mesuré : un fichier retiré fait
  échouer la notification suivante) ; son entrypoint écrit donc une fois les trois valeurs dans un
  tmpfs de son conteneur (`0600`, `nobody`), puis les retire de son environnement. Un conteneur
  d'initialisation qui écrirait dans un volume tmpfs partagé ne convient pas : le volume se vide dès
  que son dernier conteneur s'arrête (mesuré).

- **Retour arrière** : par les digests, comme `deploy.sh`. Le retour arrière intégré de Coolify ne
  liste que les images qu'il a construites lui-même, rien pour une Compose qui référence des images
  de registre.

### Créer dans Infisical (instance du propriétaire)

1. Trois projets « Secret Management » : `ntauth-shared` (`DATA_ENCRYPTION_KEYS`), `ntauth-api`
   (`BETTER_AUTH_SECRETS`) et `ntauth-worker` (`SMTP_PASSWORD`), environnement `prod`, dossier `/`.
   Valeurs générées comme dans le tableau des secrets plus haut (`v1:<openssl rand -base64 32>`,
   `1:<openssl rand -base64 32>`), sans référence `${...}` (l'entrypoint ne les développe pas). Le
   découpage en projets tient lieu de rôles : les rôles personnalisés (droits par dossier) sont
   réservés à Infisical Enterprise (refus mesuré sur l'image auto-hébergée).
2. Deux machine identities, rôle d'organisation `No Access`, méthode Universal Auth :
   - `ntauth-api`, membre `Viewer` de `ntauth-shared` et `ntauth-api` ;
   - `ntauth-worker`, membre `Viewer` de `ntauth-shared` et `ntauth-worker`.

   Pour chacune : TTL d'access token court (1 h : il ne sert qu'au démarrage), « Client Secret
   Trusted IPs » et « Access Token Trusted IPs » limités à l'adresse publique du serveur Coolify, un
   client secret dont la description nomme le serveur. L'essai vérifie que l'identité de l'API ne lit
   pas `ntauth-worker` (`403`).

3. Noter les identifiants des trois projets et les deux client ID ; les client secrets ne s'affichent
   qu'une fois, ils vont directement dans Coolify.

### Créer dans Coolify

1. Ressource « Docker Compose » depuis le dépôt (tag de release ou branche `main`), Base Directory
   `/`, Docker Compose Location `/compose.coolify.yaml`. Aucun domaine dans l'interface : les labels
   sont dans le fichier.
2. Réglages avancés : « Compose deployment: Raw » ; « Preserve Repository During Deployment »
   activé (`deploy/caddy` et `deploy/observability` sont montés depuis le dépôt ; le mode Raw crée
   chaque source de montage en dossier avant de copier le dépôt, d'où des montages de dossiers et non
   de fichiers) ; « Connect To Predefined Network » désactivé.
3. Variables de la ressource (les secrets en « locked », jamais affichés ensuite) :

   | Variable                                                                                 | Valeur                                                                                    |
   | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
   | `IMAGE_REGISTRY`                                                                         | `ghcr.io/neotamia`                                                                        |
   | `API_IMAGE_DIGEST`, `WORKER_IMAGE_DIGEST`, `WEB_IMAGE_DIGEST`                            | digests `sha256:` de `ntauth-api-infisical`, `ntauth-worker-infisical`, `ntauth-web`      |
   | `NTAUTH_DOMAIN`                                                                          | domaine public, DNS vers le serveur Coolify                                               |
   | `EDGE_NETWORK`                                                                           | UUID de la ressource (nom de son réseau)                                                  |
   | `INFISICAL_API_URL`                                                                      | URL de l'instance Infisical du propriétaire (`https://...`)                               |
   | `INFISICAL_ENV`                                                                          | `prod`                                                                                    |
   | `INFISICAL_SHARED_PROJECT_ID`, `INFISICAL_API_PROJECT_ID`, `INFISICAL_WORKER_PROJECT_ID` | identifiants des trois projets                                                            |
   | `INFISICAL_API_CLIENT_ID`, `INFISICAL_WORKER_CLIENT_ID`                                  | client ID des deux identités                                                              |
   | `INFISICAL_API_CLIENT_SECRET`, `INFISICAL_WORKER_CLIENT_SECRET` (locked)                 | client secrets                                                                            |
   | `POSTGRES_PASSWORD`, `REDIS_PASSWORD` (locked)                                           | `openssl rand -hex 24` chacun                                                             |
   | `NTFY_URL`, `NTFY_TOKEN`, `WATCHDOG_URL` (locked)                                        | comme `deploy/secrets/` (section Premier déploiement)                                     |
   | `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_FROM`                        | relais SMTP (TLS obligatoire)                                                             |
   | `NODE_EXPORTER_TEXTFILE_DIR`                                                             | dossier du collecteur sur le serveur (défaut `/var/lib/node_exporter/textfile_collector`) |
   | `NTSCOUT_REDIRECT_URIS`, `OAUTH_CORS_ORIGINS`                                            | comme `deploy/production.env.example`                                                     |

   Droits Coolify : seuls les membres de l'équipe en « Read secrets » ou « Write » lisent les valeurs
   verrouillées (une écriture permet toujours de les relire par un déploiement).

4. Pre-deployment command, conteneur `postgres` : la dernière ligne de
   `deploy/coolify/pre-deployment.sh` (dump au format custom sur le volume de la base, les trois
   derniers gardés). Coolify l'exécute dans l'ancien PostgreSQL avant d'arrêter les anciens
   conteneurs, donc avant que la nouvelle API migre ; un échec annule le déploiement, anciens
   conteneurs en place. Rien sur un premier déploiement. La sauvegarde chiffrée quotidienne de l'hôte
   reste en place (`docs/operations/backups.md`), avec `COMPOSE_PROJECT_NAME=<uuid>`,
   `COMPOSE_FILE=/data/coolify/applications/<uuid>/docker-compose.yaml` et
   `ENVIRONMENT_FILE=/data/coolify/applications/<uuid>/.env` dans `/etc/ntauth/backup.env`.
5. Post-deployment command, conteneur `api` : `curl -fsS -o /dev/null http://localhost:8080/ready`.
   Coolify n'en tient pas compte en cas d'échec : la vraie vérification est
   `deploy/coolify/verify.sh https://$NTAUTH_DOMAIN`, depuis n'importe quel poste (issuer exact, JWKS,
   `/metrics`, `/health`, `/ready` en `404`, HSTS, pas d'en-tête `Server`, body de plus de 1 Mio en
   `413`) ; `--first-deployment` saute le JWKS avant P1.

### Déployer, P1, retour arrière

1. Avant de saisir les digests : leur signature et leur SBOM, comme le préflight :
   `ENVIRONMENT_FILE=<fichier 0600 avec IMAGE_REGISTRY et les trois digests> IMAGE_VARIANT=infisical
PREFLIGHT_SCOPE=images deploy/scripts/preflight.sh`. Lire la fiche de chaque nouvelle migration
   (`docs/operations/migrations.md`).
2. Déployer depuis Coolify, puis `deploy/coolify/verify.sh`.
3. P1, une seule fois, en passant par l'entrypoint (les commandes opérateur ont besoin des secrets) :
   `docker exec -it <conteneur api> infisical-entrypoint bun cli/bootstrap-admin.js` avec les mêmes
   variables `NTAUTH_BOOTSTRAP_ADMIN_*` que plus haut, puis
   `docker exec -e NTSCOUT_REDIRECT_URIS ... <conteneur api> infisical-entrypoint bun cli/seed-ntscout.js`.
4. Retour arrière : remettre dans Coolify les trois digests de la release précédente (les noter à
   chaque déploiement, Coolify n'en garde pas l'historique), puis redéployer. Aucune migration n'est
   défaite (même règle que `deploy.sh`). Indisponibilité : Coolify arrête les anciens conteneurs avant
   de démarrer les nouveaux (pas de remplacement progressif pour une Compose).
5. Rotation d'un secret Infisical : modifier la valeur, puis redémarrer le service (les secrets sont
   lus au démarrage) ; procédures de `docs/operations/secret-rotation.md`. Rotation d'un client secret :
   en créer un second, le saisir dans Coolify, redéployer, révoquer l'ancien.

Infisical indisponible : les conteneurs déjà démarrés continuent ; un redémarrage de l'API ou du
worker échoue tant qu'Infisical ne répond pas (`infisical: sign-in failed`, aucun secret affiché).
Repli : les images sans Infisical et `compose.production.yaml` avec `deploy/secrets/`.

NTAcorn (spec M1 à M5) : même schéma, `acorn-caddy` lit les mêmes labels `caddy*` et se raccorde au
réseau de l'environnement, qui devient `EDGE_NETWORK` ; à son jalon M5, le fournisseur de secrets
Infisical d'NTAcorn pourra remplacer l'entrypoint.

## Test de fumée

`deploy/scripts/smoke-production.sh` construit les images, démarre cette Compose (projet
`ntauth-smoke`, CA interne de Caddy, proxy sur `127.0.0.1:58443`), exécute P1, vérifie le routage
public (SEC-33) et les trois cibles Prometheus, puis supprime le projet et ses volumes. Les secrets
ntfy et `watchdog_url` y visent des URL injoignables. `SMOKE_PROJECT`, `SMOKE_HTTPS_PORT` et `SMOKE_HTTP_PORT`
changent le projet et les ports.

`deploy/scripts/rollback-drill.sh <commit N-1> <commit N>` construit les images des deux commits,
les pousse dans un registre jetable sur `127.0.0.1` (de vrais digests), puis déploie avec
`deploy.sh` (`deploy/smoke/compose.drill.yaml`, secrets aux droits de production) : N-1 sur base
vide, N avec sa migration, retour à N-1 par les digests sur le schéma N, N à nouveau, puis une
release dont une migration échoue et le retour arrière par la commande affichée. Entre deux étapes,
connexion et job email écrits par l'API. Ports `DRILL_HTTPS_PORT` (58943), `DRILL_HTTP_PORT` (58980)
et `DRILL_REGISTRY_PORT` (58955), en 3 min environ
([preuve](../docs/operations/evidence/2026-12-26-deploy-rollback-local.md)). Il échoue si N-1 ne
tourne pas sur le schéma N ou si un schéma autre que celui de N reste après le retour arrière ou la
migration qui échoue (`pg_dump --schema-only`). La CI le rejoue sur chaque pull request qui touche
une migration ou `drizzle-orm` (`.github/workflows/migration-drill.yaml`, NTAUTH-145) ;
`DRILL_BUILDER` et `DRILL_CACHE_DIR` y ajoutent un cache BuildKit, `DRILL_SUMMARY_FILE` (par défaut
`$GITHUB_STEP_SUMMARY`) reçoit le résumé.

`deploy/scripts/coolify-trial.sh <commit N-1> <commit N>` essaie le déploiement [Coolify](#coolify) :
Infisical officiel jetable, `caddy-docker-proxy` à la place du proxy de Coolify, `compose.coolify.yaml`
déployé comme en mode Raw, N-1, P1, N, retour arrière par les digests, et après chaque étape
`deploy/coolify/verify.sh`, la chaîne de proxys (SEC-32, SEC-33) et l'absence de secret dans les
journaux. Ports `TRIAL_HTTPS_PORT` (58843), `TRIAL_HTTP_PORT` (58880), `TRIAL_REGISTRY_PORT`
(58855), `TRIAL_INFISICAL_PORT` (58860), en 3 min environ
([preuve](../docs/operations/evidence/2026-12-26-coolify-infisical-local.md)).

`deploy/scripts/alerting-drill.sh` démarre la même stack avec un ntfy jetable en HTTPS
(`deploy/smoke/compose.alerting.yaml`), simule deux pannes et attend chaque notification, déclenchée
puis résolue (`docs/operations/alerts.md#notifications`), en 15 min environ.

`deploy/scripts/watchdog-drill.sh` démarre Prometheus et Alertmanager avec un dead man's switch
jetable (`deploy/smoke/compose.watchdog.yaml`), vérifie le ping `Watchdog` régulier, puis qu'il
cesse quand Alertmanager ou Prometheus s'arrête (`docs/operations/alerts.md#veille-externe`), en
20 min environ.

`deploy/smoke/compose.load.yaml` prépare une stack au test de charge `tooling/load/run.ts --target`
(base `ntauth_loadtest` et Redis publiés sur `127.0.0.1`, plafonds par IP relevés) : jamais sur la
stack de production, voir
[`2026-12-25-load-local-stack.md`](../docs/operations/evidence/2026-12-25-load-local-stack.md).

## Exploitation

Voir [`docs/operations/`](../docs/operations/README.md) : migrations et retour arrière
([`migrations.md`](../docs/operations/migrations.md)), rotation des secrets, sauvegardes, alertes.
