# Déploiement de NTAuth v2

## Images

`docker/Dockerfile` construit trois cibles depuis la racine du dépôt : `api` (avec les commandes
opérateur `cli/bootstrap-admin.js`, `cli/seed-ntscout.js`, `cli/reset-mfa.js`,
`cli/secret-rotated.js` et les migrations), `worker` et `web`. Toutes tournent avec l'utilisateur
non privilégié `bun`, sur un système de fichiers en lecture seule. Le workflow OCI publie les
images, signées par cosign avec leur SBOM attesté ; le déploiement les référence par digest, vérifié
avant usage (`docs/operations/releases.md`).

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

1. `cp deploy/production.env.example deploy/production.env`, renseigner les digests, le domaine,
   l'email ACME et le SMTP. Le worker exige TLS : STARTTLS obligatoire sur 587, ou
   `SMTP_SECURE=true` pour le TLS implicite sur 465 (TLS 1.2 minimum). Un relais qui n'annonce pas
   STARTTLS fait échouer l'envoi avant l'authentification (`jobs.last_error_code = SMTP_TLS`, job réessayé).
   `SMTP_ALLOW_INSECURE=true` (SMTP en clair) n'existe que pour le Mailpit de développement et de
   test : le worker refuse de démarrer avec sous `NODE_ENV=production`.
2. Créer `deploy/secrets/` (`chmod 700`), un fichier par secret, sans retour à la ligne, lisibles par
   les conteneurs :

   | Fichier                | Contenu                                                 |
   | ---------------------- | ------------------------------------------------------- |
   | `postgres_password`    | `openssl rand -hex 24`                                  |
   | `database_url`         | `postgres://ntauth:<mot de passe>@postgres:5432/ntauth` |
   | `redis_password`       | `openssl rand -hex 24`                                  |
   | `redis_url`            | `redis://:<mot de passe>@redis:6379`                    |
   | `better_auth_secrets`  | `1:<openssl rand -base64 32>`                           |
   | `data_encryption_keys` | `v1:<openssl rand -base64 32>`                          |
   | `smtp_password`        | mot de passe SMTP (vide si aucun)                       |
   | `ntfy_url`             | URL du topic d'alerte, `https://<serveur ntfy>/<topic>` |
   | `ntfy_token`           | jeton d'accès ntfy (`tk_...`) du compte qui publie      |
   | `watchdog_url`         | URL de ping de la veille externe (NTAUTH-143)           |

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

3. Démarrer :

   ```sh
   compose="docker compose --env-file deploy/production.env -f compose.production.yaml"
   $compose pull
   $compose up -d --wait --wait-timeout 240
   ```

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

Remplacer les digests puis `$compose up -d --wait`. Les migrations restent rétrocompatibles : un
retour arrière remet les digests précédents et ne défait aucune migration (`down.sql` existe pour un
retour opérateur exceptionnel, après sauvegarde). Ne jamais supprimer le volume `postgres-data`.

## Test de fumée

`deploy/scripts/smoke-production.sh` construit les images, démarre cette Compose (projet
`ntauth-smoke`, CA interne de Caddy, proxy sur `127.0.0.1:58443`), exécute P1, vérifie le routage
public (SEC-33) et les trois cibles Prometheus, puis supprime le projet et ses volumes. Les secrets
ntfy et `watchdog_url` y visent des URL injoignables. `SMOKE_PROJECT`, `SMOKE_HTTPS_PORT` et `SMOKE_HTTP_PORT`
changent le projet et les ports.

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

Voir [`docs/operations/`](../docs/operations/README.md) : rotation des secrets, sauvegardes,
alertes.
