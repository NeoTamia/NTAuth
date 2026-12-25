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

| Service             | Réseaux                                            | Rôle                                                       |
| ------------------- | -------------------------------------------------- | ---------------------------------------------------------- |
| `proxy` (Caddy)     | `edge` (adresse fixe `10.89.0.2`), ports 80 et 443 | seule entrée publique, TLS, routage SEC-33                 |
| `web` (Nuxt)        | `edge`                                             | pages, appelle l'API en interne pour le rendu serveur      |
| `api`               | `edge`, `data`                                     | `/api/*`, `/.well-known/*` ; migrations au démarrage       |
| `worker`            | `data`, `egress`                                   | outbox email, purges, rechiffrement                        |
| `postgres`, `redis` | `data` (interne, sans accès extérieur)             | données ; Redis sans persistance, protégé par mot de passe |

Le proxy (`deploy/caddy/Caddyfile`) envoie `/api/*` et `/.well-known/*` à l'API et le reste à Nuxt,
refuse `/metrics`, `/health` et `/ready` (`404`), écrase `X-Forwarded-For`, `-Proto` et `-Host`, ajoute
HSTS et retire `Server`. L'API ne lit `X-Forwarded-For` que depuis l'adresse du proxy
(`TRUSTED_PROXY_CIDRS=10.89.0.2/32`, SEC-32). L'issuer vaut `https://$NTAUTH_DOMAIN/api/auth`
quelle que soit la requête (SEC-01).

Taille des bodies (V2-NV1) : Caddy coupe tout body au-delà de 1 Mio (`request_body max_size`, `413`),
y compris un body chunked ou HTTP/2 sans longueur, que Caddy transmettrait sinon tel quel ; Nuxt
derrière le catch-all ne reçoit donc jamais plus. L'API a le même plafond (`maxRequestBodySize`), puis
une limite par route avant tout rate limit : 16 Kio pour les routes dont le sujet est lu dans le body
(connexion, mot de passe oublié, reset, invitations, `oauth2/token`), 256 Kio pour les policies,
64 Kio ailleurs. Au-delà, l'API répond `413 PAYLOAD_TOO_LARGE` (RFC 9457).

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

   Sauvegarder ces fichiers dans un coffre : sans eux, les données chiffrées d'une sauvegarde sont
   illisibles. Ne jamais définir `BETTER_AUTH_SECRET` (singulier) : l'API refuse de démarrer.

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
   `curl -o /dev/null -w '%{http_code}' https://$NTAUTH_DOMAIN/metrics` (`404`).

Un administrateur seul qui a perdu son appareil TOTP : `$compose exec -e DATABASE_URL_FILE=/run/secrets/database_url
-e DATA_ENCRYPTION_KEYS_FILE=/run/secrets/data_encryption_keys api bun cli/reset-mfa.js --email <email>`
(audité `mfa.reset`, acteur `system`).

## Mises à jour et retour arrière

Remplacer les digests puis `$compose up -d --wait`. Les migrations restent rétrocompatibles : un
retour arrière remet les digests précédents et ne défait aucune migration (`down.sql` existe pour un
retour opérateur exceptionnel, après sauvegarde). Ne jamais supprimer le volume `postgres-data`.

## Test de fumée

`deploy/scripts/smoke-production.sh` construit les images, démarre cette Compose (projet
`ntauth-smoke`, CA interne de Caddy, proxy sur `127.0.0.1:58443`), exécute P1 et vérifie le routage
public (SEC-33), puis supprime le projet et ses volumes.

## Exploitation

Voir [`docs/operations/`](../docs/operations/README.md) : rotation des secrets, sauvegardes,
alertes.
