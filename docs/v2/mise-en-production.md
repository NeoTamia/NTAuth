# Plan de mise en production de NTAuth v2

Rédigé le 2026-12-25 sur `rewrite/v2`. Rien de ce plan n'a été exécuté sur `dev`, `main` ou un
serveur : chaque étape marquée **(propriétaire)** attend son accord.

## 1. Ce qu'il reste avant `dev`

### 1.1 Travail sur `rewrite/v2`

| Ticket                         | Sujet                                                                                        | État                   |
| ------------------------------ | -------------------------------------------------------------------------------------------- | ---------------------- |
| NTAUTH-139                     | type `App` allégé (TS7056), puis `413 PAYLOAD_TOO_LARGE`                                     | fusionné le 2026-12-25 |
| NTAUTH-128, 129, 134, 140      | rotation des secrets, audits de session, `503` sans PostgreSQL, tokens d'un client désactivé | fusionné le 2026-12-25 |
| NTAUTH-130, 131, 133, 141      | restauration chronométrée, SBOM et signature, drizzle AOT, `environment`                     | fusionné le 2026-12-25 |
| NTAUTH-126, 127, 135, 136, 137 | matrice SEC-27, logs P3, suite navigateur, smoke et chaos en CI, badge                       | fusionné le 2026-12-26 |
| NTAUTH-132, 138                | contrats du frontend, révocation du consentement                                             | fusionné le 2026-12-26 |
| NTAUTH-142                     | Prometheus et Alertmanager dans la Compose de production, ntfy                               | en cours               |
| NTAUTH-125                     | charge SEC-16 sur le VPS cible                                                               | bloqué : pas de VPS    |

NTAUTH-124 (introspection RFC 7662) et NTAUTH-116 à 123 sont post-V1 : ils ne bloquent pas.

Condition de sortie de `rewrite/v2` : tous les tickets ci-dessus livrés sauf NTAUTH-125, CI verte
(`ci`, `oci` en pull request, `security`), `bun run check`, tests unitaires, d'intégration,
`test:sec` et E2E verts, `apps/api/dist/app.d.ts` sous le budget fixé par NTAUTH-139.

### 1.2 Nettoyage du dépôt avant la pull request **(propriétaire)**

- `dev` est un ancêtre de `rewrite/v2` (99 commits d'avance, aucun de retard au 2026-12-25) : la
  fusion se fait sans conflit, par une pull request `rewrite/v2` vers `dev`, en merge commit pour
  garder l'historique des lots.
- Pull request #9 (`release-please--branches--dev`) : release de la v1 jamais publiée, à fermer ;
  Release Please la régénère depuis le nouveau `dev`.
- Pull requests Renovate #11 à #20 (vers `dev`) : écrites contre les dépendances de la v1 ; les
  fermer, Renovate les recrée contre la v2. #16 proposerait Better Auth 1.7.31, en dessous de la
  1.7.32 épinglée par S0. #21 (vers `main`) suit la même règle.
- `dev` et `main` n'ont aucune protection de branche : proposer au minimum les checks `ci` requis
  et l'interdiction du force push (réglage du dépôt).

## 2. De `dev` à `main` et première release

1. Pull request `rewrite/v2` vers `dev` **(propriétaire)**, CI verte sur `dev` après fusion.
2. Release Please ouvre la pull request de release sur `dev`. Le manifest est à `0.0.0` et
   `initial-version` vaut `0.1.0` : sans réglage, la première release sera `api-v0.1.0`,
   `web-v0.1.0`, `worker-v0.1.0`, `elysia-auth-v0.1.0`, `permissions-v0.1.0`, ce que le
   propriétaire a retenu (décision 5.1).
3. Fusion de la release **(propriétaire)** : les tags `api-v*`, `web-v*`, `worker-v*` déclenchent
   `oci.yaml` (build, scan Trivy, SBOM, signature cosign, publication GHCR). Publication npm des
   packages en pause (décision 5.4) : leurs tags ne publient rien.
4. Le workflow GitFlow de NeoTamia promeut la release vers `main`.
5. Relever les digests publiés : ils vont dans `deploy/production.env` (déploiement par digest).

## 3. Données de la v1

**Aucune reprise.** Décision D6 de la spec, confirmée par le propriétaire le 2026-12-25 : aucun
environnement v1 déployé ne porte de données à garder, et NTScout n'est branché sur aucun NTAuth en
production.

- Le volume local `ntauth_postgres-data` (base v1 de développement, 79 Mo) reste intact et
  inutilisé : la Compose de développement de la v2 utilise `ntauth_postgres18-data`.
- Aucun script de migration n'est donc écrit. Les schémas diffèrent de toute façon (tables OAuth
  renommées par Better Auth `oauth-provider`, `oauth_client`, `oauth_refresh_token`, contextes
  d'autorisation, journal Drizzle 1 au lieu des migrations `0000` à `0019`).
- Garde-fou : la Compose de production v1 et celle de la v2 portent le même nom de projet
  (`ntauth-production`) et le même volume (`postgres-data`). Le serveur de production doit être
  neuf, ou ce volume absent : sur une base v1, la migration initiale de la v2 échouerait au
  premier `CREATE TABLE` et l'API ne démarrerait pas (échec fermé, mais à éviter). Vérification
  dans la checklist (4.1).

### 3.1 Branchement de NTScout

Pas de bascule depuis la v1 : c'est le premier branchement. Côté NTScout :

| Réglage           | Valeur                                                                                                                                                             |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| issuer, discovery | `https://$NTAUTH_DOMAIN/api/auth`, `/.well-known/openid-configuration`                                                                                             |
| client            | `ntscout`, public, sans secret, Authorization Code + PKCE S256                                                                                                     |
| scopes            | `openid profile email offline_access ntscout:access`                                                                                                               |
| `resource`        | `urn:neotamia:service:ntscout` à l'autorisation et au refresh                                                                                                      |
| redirect URIs     | exactes, posées par `cli/seed-ntscout.js` (`NTSCOUT_REDIRECT_URIS`, `..._POST_LOGOUT_...`)                                                                         |
| déconnexion       | `oauth2/end-session` avec `id_token_hint` et une `post_logout_redirect_uri` enregistrée                                                                            |
| API NTScout       | `@neotamia/elysia-auth` avec l'option `environment` posée (NTAUTH-141), obligatoire en production ; npm en pause (5.4) : source du package à choisir (question 15) |

Ordre : staging NTAuth et NTScout, parcours P7 de bout en bout, puis production. NTScout n'a pas
d'ancien fournisseur vers lequel revenir : sa mise en service suit le go de NTAuth, et son retour
arrière est de rester fermé tant que NTAuth ne répond pas.

## 4. Checklist de mise en production (NTAUTH-114)

Chaque ligne demande une preuve (lien, sortie de commande, fichier de `docs/operations/evidence/`)
et un responsable. Les tickets d'origine sont entre parenthèses.

### 4.1 Serveur et réseau

- [ ] VPS dédié, Docker et Compose à jour, aucun volume `ntauth-production_*` préexistant (3).
- [ ] DNS de `$NTAUTH_DOMAIN` vers le VPS, ports 80 et 443 seuls ouverts ; SSH par clé uniquement.
- [ ] Certificat ACME émis par Caddy (`CADDY_TLS` = email), HSTS présent, `Server` absent.
- [ ] `/metrics`, `/health`, `/ready` en `404` depuis l'extérieur (SEC-33).

### 4.2 Secrets (NTAUTH-128, `docs/operations/secret-rotation.md`)

- [ ] `deploy/secrets/` en `0700`, un fichier par secret, aucun dans l'image, les logs ou Git.
- [ ] Copie des secrets (`better_auth_secrets`, `data_encryption_keys`, mots de passe) et de la clé
      GPG privée des sauvegardes dans un coffre hors du VPS.
- [ ] `BETTER_AUTH_SECRET` (singulier) absent ; `SMTP_ALLOW_INSECURE` absent.
- [ ] Rotation de `BETTER_AUTH_SECRETS` répétée une fois en staging, audit `auth.secret.rotated` lu.
- [ ] Sous Coolify (NTAUTH-146, `deploy/README.md#coolify`) : projets Infisical `ntauth-shared`,
      `ntauth-api`, `ntauth-worker` ; machine identities `ntauth-api` et `ntauth-worker` en Universal
      Auth, rôle d'organisation `No Access`, `Viewer` de leurs seuls projets, IP de confiance limitées
      au serveur ; client secrets, mots de passe PostgreSQL et Redis, `NTFY_*` et `WATCHDOG_URL` en
      variables verrouillées de la ressource ; droits « Read secrets » de l'équipe Coolify revus.

### 4.3 Images et chaîne d'approvisionnement (NTAUTH-109, 131)

- [ ] Images publiées par tag de release, scan Trivy sans vulnérabilité haute non acceptée.
- [ ] SBOM et signature vérifiés sur les digests déployés.
- [ ] `deploy/production.env` ne référence que des digests.

### 4.4 Déploiement et migrations (NTAUTH-110, 113)

- [ ] `deploy/scripts/smoke-production.sh` vert sur le commit de la release (NTAUTH-136 en CI).
- [ ] Compte de déploiement à l'uid 1000 (celui de `bun` dans les images), `deploy/secrets/` aux
      droits vérifiés par `deploy/scripts/preflight.sh` (`0600`, `0640` groupe 65534 pour
      Alertmanager) ; cosign et jq installés.
- [ ] `preflight.sh` vert sur le VPS, **avec** la vérification cosign (signature et SBOM des trois
      digests de release).
- [ ] Déploiement par `deploy/scripts/deploy.sh` : copie datée de `production.env`, sauvegarde avant
      migration, vérifications après déploiement vertes. Migrations sous verrou consultatif, une
      seule instance API. Fait en local le 2026-12-26
      ([preuve](../operations/evidence/2026-12-26-deploy-rollback-local.md)) ; reste le VPS.
- [ ] Retour arrière répété en staging : digests précédents, sans `down.sql`
      (`deploy/scripts/rollback-drill.sh` ou les images de GHCR). Fait en local le 2026-12-26 :
      N-1 tourne sur le schéma N, environ 1 s d'indisponibilité par déploiement.
- [ ] Job CI **Migration drill** vert sur chaque pull request de la release qui touche une migration
      ou `drizzle-orm` (NTAUTH-145, `.github/workflows/migration-drill.yaml`) ; validé en local le
      2026-12-26, à constater sur la première pull request réelle.
- [ ] Fiche de chaque migration de la release lue (`docs/operations/migrations.md`).
- [ ] Sous Coolify : ressource Docker Compose en mode **Raw** sur `compose.coolify.yaml`, « Preserve
      Repository During Deployment » activé, `EDGE_NETWORK` égal à l'UUID de la ressource ;
      pre-deployment command (dump, conteneur `postgres`) et post-deployment command (`/ready`,
      conteneur `api`) saisies ; `PREFLIGHT_SCOPE=images IMAGE_VARIANT=infisical preflight.sh` vert
      sur les digests ; `deploy/coolify/verify.sh` vert après chaque déploiement ; retour arrière par
      les digests précédents répété une fois. Fait en local le 2026-12-26 derrière un
      `caddy-docker-proxy` et un Infisical officiel jetables
      ([preuve](../operations/evidence/2026-12-26-coolify-infisical-local.md)) ; reste le serveur réel.
- [ ] P1 : `bootstrap-admin`, enrôlement TOTP de l'administrateur (P2), `seed-ntscout`.
- [ ] `openid-configuration` : issuer exact ; JWKS avec la première clé de signature.

### 4.5 Sauvegardes et reprise (NTAUTH-112, 130)

- [ ] `backup-postgres.sh` quotidien par timer systemd, rétention 30 jours, copie hors VPS.
- [ ] Restauration chronométrée sous le RTO de 1 h, preuve datée.
- [ ] Métrique `ntauth_backup_last_success_timestamp_seconds` et alerte associée.

### 4.6 Supervision (NTAUTH-111, 142, 143)

- [ ] Prometheus et Alertmanager démarrés, cibles `api`, `worker` et `node` en `up`.
- [ ] Serveur ntfy auto-hébergé hors du VPS : `deny-all` par défaut, compte en écriture seule sur le
      topic et son jeton (`deploy/secrets/ntfy_url`, `ntfy_token`), compte en lecture seule sur le
      téléphone d'astreinte.
- [ ] Une panne simulée sur le VPS (`stop api`) produit une notification reçue, puis résolue.
- [ ] Veille externe (NTAUTH-143) : check du dead man's switch créé hors du VPS
      (`deploy/secrets/watchdog_url`), un ping reçu toutes les 2 min, `stop alertmanager` le fait
      alerter par son propre canal.
- [ ] Journaux JSON conservés (rotation du driver Docker), `requestId` retrouvable.
- [ ] Astreinte : qui reçoit les alertes, qui peut restaurer, qui peut réinitialiser un MFA.

### 4.7 Charge et modes dégradés (NTAUTH-115, 125)

- [ ] `bun run test:load` sur le VPS cible (au moins 4 vCPU), seuils SEC-16 tenus, preuve versionnée
      (NTAUTH-125).
- [ ] Pannes Redis, SMTP et PostgreSQL observées et reprises (`test:chaos`, NTAUTH-134, 136).

### 4.8 Sécurité (NTAUTH-108)

- [ ] Audit du 2026-12-25 : ses 18 correctifs présents dans la release ; réserves T15 et T16 traitées
      (NTAUTH-140, 141) ou acceptées par écrit.
- [ ] `test:sec` vert sur la release ; threat model à jour.
- [ ] Parcours P7 en E2E contre le staging, NTScout réel.

### 4.9 Go / no-go

- [ ] Toutes les cases ci-dessus cochées ou une exception écrite par le propriétaire.
- [ ] Fenêtre de mise en service, retour arrière décidé à l'avance (digests précédents ou arrêt de
      la stack ; aucune donnée v1 à restaurer).

## 5. Décisions du propriétaire

Prises le 2026-12-25 :

1. **Première release** : tout en `0.1.0` (comportement par défaut de Release Please, pas de
   `release-as`).
2. **Protection de `dev` et `main`** : checks `ci` requis et force push interdit, appliqués au
   moment de la fusion vers `dev`.
3. **Récepteur des alertes** : ntfy (NTAUTH-142).
4. **npm** : pas de publication pour l'instant (l'organisation `@neotamia` existe) ;
   `npm-release.yaml` ne se lance plus qu'à la main, en dry run. Vérifié le 2026-12-26 : aucun
   secret `NPM_TOKEN` sur le dépôt, `@neotamia/permissions` et `@neotamia/elysia-auth` absents du
   registre. `@neotamia/nook-run` (NTNook) publie déjà par trusted publishing : il suffira d'une
   première version de chaque package (token granulaire temporaire, ou `npm publish` manuel du
   propriétaire), puis du trusted publisher.
5. **Rotation de `BETTER_AUTH_SECRETS`** (NTAUTH-128) : commande opérateur explicite, le mode
   `emergency` supprime toutes les sessions, TM-19 en « Mitigated » : validé tel quel.
6. **Issue amont Bun** (NTAUTH-133) : ne pas l'ouvrir pour l'instant ; aucun doublon trouvé.

7. **Threat model** : TM-05 et TM-06 en « Mitigated » ; comportement de `oauth_query` relevé par
   NTAUTH-135 (ré-encodage par la page, nouvelle signature pour la sélection d'organisation) gardé.
8. **NTAUTH-138** : réserves acceptées (clients `skip_consent` non listés, access tokens JWT valables
   jusqu'à 15 min si Redis est indisponible pendant une révocation, dernier usage lu dans l'audit).
9. **Limites CPU** : API 2, PostgreSQL 2 ; le VPS devra avoir au moins 4 vCPU (NTAUTH-125).
10. **ntfy auto-hébergé** hors du VPS de NTAuth (Apprise en alternative) ; veille externe Watchdog
    (NTAUTH-143) vers un moniteur « push » d'Uptime Kuma auto-hébergé hors du VPS.
11. **Caddy** : 1 CPU au lieu de 0,5 (plafond atteint pendant la mesure locale).
12. **Destinataire masqué des jobs email en échec** : souhaité si conforme au RGPD ; analyse et
    conditions dans NTAUTH-144.

En attente :

13. **Staging** : pas encore de VPS. NTAUTH-125 et les preuves « depuis staging » de NTAUTH-109 à 115
    restent ouvertes ; en attendant, mesures locales derrière Nook.
14. **Validation du plan** : 1.2 et pull request vers `dev` autorisés le 2026-12-26 ; fusion à son accord.
15. **`@neotamia/elysia-auth` pour NTScout sans npm** (npm demande une première publication manuelle, voir 4) : tarball de la release attaché au tag GitHub,
    dépendance Git épinglée sur le tag, ou réactivation de GitHub Packages seul.

## 6. Tickets v1 du milestone H (NTAUTH-40)

Rapprochés du travail v2 le 2026-12-26. Leur critère commun « preuves reproductibles depuis
staging » est porté par la checklist (section 4) : chaque exercice local a son script, à rejouer sur
le staging puis la production.

| Ticket     | Sujet                                      | État    | Ce qui reste                                                                 |
| ---------- | ------------------------------------------ | ------- | ---------------------------------------------------------------------------- |
| NTAUTH-106 | Compose de production                      | Done    | rejeu de `smoke-production.sh` sur le staging (4.4)                          |
| NTAUTH-108 | threat model et revue sécurité             | Done    | réserves TM-12 et TM-15 (partielles), revue à chaque déclencheur             |
| NTAUTH-112 | sauvegarde et restauration                 | Done    | timer et copie hors VPS sur l'hôte, exercice en staging (4.5)                |
| NTAUTH-111 | logs, métriques, alertes                   | ouvert  | tableaux de bord (Grafana, avec NTAUTH-123), alerte simulée sur le VPS (4.6) |
| NTAUTH-115 | charge et récupération                     | ouvert  | mesure sur le VPS (NTAUTH-125), pannes rejouées en staging (4.7)             |
| NTAUTH-110 | déploiement VPS, migrations contrôlées     | Done    | local fait (6.1) ; premier `deploy.sh` et préflight cosign sur le VPS (4.4)  |
| NTAUTH-113 | migrations de production et retour arrière | Done    | local fait (6.1) ; retour arrière rejoué en staging (4.4)                    |
| NTAUTH-114 | checklist de mise en production            | à faire | la section 4 ; fermé au go                                                   |

### 6.1 Déploiement et migrations (NTAUTH-110, 113)

La v1 avait `deploy/scripts/deploy.sh`, `preflight.sh`, un conteneur `migrate` et
`docs/operations/migrations.md`. En v2, l'API applique les migrations au démarrage sous verrou
consultatif, et chaque migration a son `down.sql` testé (SEC-10) : pas de conteneur `migrate`
(l'exercice local n'en a pas montré le besoin). Fait le 2026-12-26, sans VPS :

- `deploy/scripts/preflight.sh` : digests `sha256:` complets, signature cosign et attestation SBOM
  de chaque digest pour l'identité du workflow `oci.yaml` d'un tag de release, secrets (dossier
  `0700`, droits par conteneur lecteur, non vides, sans retour à la ligne final), `BETTER_AUTH_SECRET`
  et `SMTP_ALLOW_INSECURE` absents, `CADDY_TLS=internal` refusé en production, dossier du node
  exporter, espace disque, Compose valide et images toutes épinglées. `PREFLIGHT_SKIP_SIGNATURES=yes`
  pour des images locales, refusé en production ;
- `deploy/scripts/deploy.sh` : confirmation, préflight, copie datée `0600` de `production.env` et
  historique dans `deploy/releases/`, sauvegarde avant tout démarrage d'API sur une base non vide,
  `pull`, `up --wait`, vérifications (issuer, JWKS, `404` publics, `/ready` interne, contrôles
  partagés avec `smoke-production.sh` par `deploy/scripts/lib/checks.sh`), commande exacte de retour
  arrière en cas d'échec ;
- [`docs/operations/migrations.md`](../operations/migrations.md) : règles expand/contract,
  comportement au démarrage, sauvegarde obligatoire, fiche de chacune des six migrations (durée
  mesurée, verrous, compatibilité N-1, `down.sql` sûr ou non), retour arrière par version, fiche
  obligatoire dans la pull request d'une nouvelle migration ;
- exercice local `deploy/scripts/rollback-drill.sh` : N-1 (`c0378d3`) puis N (`9f80e57`, migration
  `job_recipient_hint`), retour à N-1 par les digests sur le schéma N, N à nouveau, migration qui
  échoue puis retour par la commande affichée
  ([preuve](../operations/evidence/2026-12-26-deploy-rollback-local.md)) ;
- NTAUTH-145 : le même exercice en CI (`.github/workflows/migration-drill.yaml`), automatique sur
  chaque pull request qui ajoute ou modifie une migration ou change `drizzle-orm` : N-1 = branche de
  base, N = commit de fusion ; échec si N-1 ne tourne pas sur le schéma N ou si un schéma autre que
  celui de N reste après le retour arrière ou la migration qui échoue. Validé en local (3 min 42 s
  sans cache, 3 min 07 s avec, BuildKit limité à 4 CPU) et par deux contre-épreuves qui le font
  échouer ([preuve](../operations/evidence/2026-12-26-migration-drill-ci-local.md)).

Constat de l'exercice : les secrets en `0600` ne sont pas lisibles par Alertmanager (`nobody`) ; ses
trois secrets passent en `0640` groupe 65534, et le compte de déploiement doit avoir l'uid 1000.

NTAUTH-146 (décision du propriétaire du 2026-12-26 : Coolify, puis NTAcorn, et Infisical par
`infisical run`) : images `ntauth-api-infisical` et `ntauth-worker-infisical` (CLI 0.46.4 épinglée par
SHA-256, entrypoint qui n'expose ni le client secret ni l'access token à l'application), publiées et
signées par `oci.yaml` ; `compose.coolify.yaml` généré depuis `compose.production.yaml` (mode Raw,
aucun port publié, labels `caddy-docker-proxy`) ; le Caddy de NTAuth reste derrière celui de Coolify
avec les mêmes routes (`deploy/caddy/routes.caddy`) et ne croit `X-Forwarded-For` que depuis le réseau
du proxy ; PostgreSQL, Redis et Alertmanager gardent leurs secrets en variables Coolify (ni la base ni
les alertes ne dépendent d'Infisical). Essai local `deploy/scripts/coolify-trial.sh`
([preuve](../operations/evidence/2026-12-26-coolify-infisical-local.md)). `deploy.sh` reste le
runbook sans Coolify.

Reste, sur le VPS (checklist 4.4) : compte de déploiement et droits des secrets, `cosign` et `jq`
installés, premier déploiement par `deploy.sh` avec la vérification cosign des images de release,
puis un retour arrière rejoué en staging avec les images de GHCR.

## 7. Post-V1 (NTAUTH-37, 116 à 124)

Restent ouverts et hors du go/no-go. Effet de la v2 :

| Ticket               | Sujet                             | Effet de la v2                                                                                                                                                                                             |
| -------------------- | --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| NTAUTH-120           | codes de récupération MFA         | **plus urgent** : le MFA est obligatoire pour les platform admins, et un admin seul sans son appareil ne revient que par `cli/reset-mfa.js` sur le serveur                                                 |
| NTAUTH-123           | Grafana (client OIDC)             | **plus urgent et plus simple** : Prometheus tourne en production (NTAUTH-142) et les tableaux de bord manquent à NTAUTH-111                                                                                |
| NTAUTH-121           | NTMetrics, NTPortal, NTNewsletter | **plus simple** : `@neotamia/elysia-auth`, catalogue IAM par service et seed du client sur le modèle NTScout ; dépend de la distribution du package sans npm (5.15)                                        |
| NTAUTH-116, 117, 118 | GitHub, Google, Microsoft         | **plus simples** : fournisseurs sociaux intégrés à Better Auth ; restent à décider la liaison de compte et la vérification d'email                                                                         |
| NTAUTH-119           | passkeys WebAuthn                 | **plus simple** : plugin passkey de Better Auth ; une table et une dépendance à ajouter                                                                                                                    |
| NTAUTH-124           | introspection RFC 7662            | **plus simple** : fournie par `@better-auth/oauth-provider`, fermée volontairement en V1 (404, absente de la découverte) ; moins urgente, `effective-policies` porte déjà les révocations                  |
| NTAUTH-122           | client credentials                | **plus simple côté protocole** (géré par le plugin, bloqué par une contrainte de `oauth_client`), mais demande un contrat de claims sans utilisateur ni organisation, que `elysia-auth` refuse aujourd'hui |

## 8. Fait sans attendre

- Ce plan, le ticket NTAUTH-142.
- Mesure de charge locale à travers la stack de production (Caddy, images, `NODE_ENV=production`)
  derrière Nook, en attendant le VPS ; elle ne remplace pas NTAUTH-125.
