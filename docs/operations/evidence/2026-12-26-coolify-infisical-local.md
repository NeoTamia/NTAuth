# Déploiement Coolify et Infisical, essai local, 2026-12-26 (NTAUTH-146)

Essai fait sur ce poste avec `deploy/scripts/coolify-trial.sh c0378d3 HEAD`, sans Coolify ni
Infisical réels : `caddy-docker-proxy` 2.13.1 (l'image du proxy Caddy de Coolify) à la place de
Coolify, et un Infisical officiel jetable (`infisical/infisical:v0.167.31`, sa base et son Redis).
Le comportement de Coolify reproduit vient de son code (v4.7.13, `ApplicationDeploymentJob.php`,
`parsers.php`, `Application.php`), lu pour ce ticket. À constater sur le premier serveur Coolify
réel.

## Montage

- **Coolify imité** : un réseau partagé (le `coolify` de Coolify) où vivent le proxy et un conteneur
  « voisin » d'un autre projet ; le réseau de la ressource (`docker network create --attachable`,
  nommé comme la ressource), auquel le proxy est connecté avant le déploiement, comme Coolify le
  fait ; `compose.coolify.yaml` déployé tel quel avec le fichier de variables de la ressource
  (`--env-file`, projet = UUID), ce que fait le mode Raw. `deploy/smoke/compose.coolify-trial.yaml`
  n'ajoute que la plomberie de l'essai : le réseau d'Infisical (à la place d'Internet) pour l'API et
  le worker, Mailpit pour le worker.
- **Infisical** : instance amorcée par `POST /api/v1/admin/bootstrap`, trois projets
  (`ntauth-shared`, `ntauth-api`, `ntauth-worker`), deux machine identities Universal Auth (rôle
  d'organisation `no-access`, `viewer` de leurs seuls projets), un client secret chacune. Constat :
  les rôles personnalisés par dossier sont refusés (« Upgrade to Infisical Enterprise plan to create
  custom roles ») ; d'où un projet par périmètre.
- **Images** : N = `HEAD`, cibles `api-infisical`, `worker-infisical` et `web` ; N-1 = `c0378d3`,
  antérieur au ticket, image `api` ou `worker` de ce commit plus la CLI et l'entrypoint de N. Poussées
  dans un registre jetable sur `127.0.0.1` : de vrais digests, comme dans Coolify.
- **Déroulé** : N-1 sur base vide, P1 (`bootstrap-admin` et `seed-ntscout` passés par
  `infisical-entrypoint`), N (pre-deployment command dans l'ancien PostgreSQL, puis migration
  `job_recipient_hint`), contrôles de la chaîne de proxys et des secrets, puis retour à N-1 en
  remettant les digests précédents dans les variables, ce que le propriétaire fera dans Coolify.
  Après chaque déploiement : post-deployment command (`/ready` dans le conteneur `api`) et
  `deploy/coolify/verify.sh` par le proxy de bord.

## Résultats (dernier passage, vert)

| Contrôle                                                                                                                                                             | Résultat                       |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| issuer exact (SEC-01), discovery `200`, `/metrics`, `/health`, `/ready` et variantes `/api/...` en `404` (SEC-33)                                                    | vert, après chaque déploiement |
| JWKS non vide (après P1), HSTS, aucun en-tête `Server` (label `caddy.header: -Server`), body de 1 Mio + 1 octet en `413`                                             | vert                           |
| P1 par l'entrypoint, connexion par le proxy de bord sur N-1, N et N-1 sur le schéma N                                                                                | vert                           |
| pre-deployment command : dump dans `/var/lib/postgresql/pre-deploy/` avant chaque déploiement non initial                                                            | vert                           |
| le Caddy de NTAuth ne croit `X-Forwarded-For` que depuis le sous-réseau du réseau de la ressource, lu sur son interface (`192.168.176.3/20` pour `192.168.176.0/20`) | vert                           |
| 20 demandes de réinitialisation avec 20 `X-Forwarded-For` forgés différents, puis une 21e : `429` (le forgé est ignoré, SEC-32)                                      | vert                           |
| un second client (le voisin, par le proxy de bord) a son propre compteur : `204` (l'API voit le vrai client, ni le proxy de bord ni le Caddy de NTAuth)              | vert                           |
| depuis le réseau partagé, `proxy:80`, `api:8080` et l'adresse du Caddy de NTAuth sur le réseau de la ressource sont injoignables                                     | vert                           |
| seul le Caddy de NTAuth est sur le réseau de la ressource ; PostgreSQL et Redis restent sur `data` (interne)                                                         | vert                           |
| processus `bun` de l'API et du worker : secrets d'Infisical présents, ni `INFISICAL_TOKEN` ni identifiants Universal Auth                                            | vert                           |
| aucune valeur secrète (secrets d'Infisical, client secrets, mots de passe) dans les 166 lignes de journaux de la stack                                               | vert                           |
| l'identité de l'API lit-elle `ntauth-worker` ? `403`                                                                                                                 | vert                           |
| Alertmanager : trois fichiers `0600` `nobody` sur son tmpfs, variables absentes de son processus                                                                     | vert                           |
| trois cibles Prometheus `up`                                                                                                                                         | vert                           |
| `SIGTERM` transmis par `infisical run` : arrêt du worker en 0,3 s, `server.stopped` journalisé                                                                       | vert                           |
| retour à N-1 par les digests : l'API tourne le digest de N-1, schéma N inchangé, connexion                                                                           | vert                           |

Durées : build et push de N 34,1 s, de N-1 7,6 s (cache chaud), démarrage d'Infisical 38,7 s,
premier déploiement 22,4 s, déploiement de N avec dump et migration 15,6 s, retour arrière 15,3 s,
essai complet environ 3 minutes.

Mémoire : chaque conteneur garde deux processus `infisical run` (projet partagé, puis projet du
service), de 68 à 71 Mo de RSS chacun, mais ce RSS compte surtout le binaire statique, partagé en
cache de pages : la mémoire du cgroup reste de 76 Mio pour l'API (limite 512 Mio) et 51 Mio pour le
worker (limite 256 Mio), bun compris. Les limites de `compose.production.yaml` suffisent.

## Mesures qui ont fixé les choix

1. **Alertmanager lit `credentials_file` à chaque notification** : Alertmanager v0.35.1 seul, un
   récepteur HTTP jetable ; une alerte notifiée avec `Authorization: Bearer` lu du fichier, puis le
   fichier retiré, l'alerte suivante échoue : `unable to read authorization credentials`. Les fichiers
   doivent donc vivre aussi longtemps qu'Alertmanager : son entrypoint les écrit sur un tmpfs à lui.
2. **Un volume tmpfs nommé se vide quand son dernier conteneur s'arrête** : écrit par un premier
   conteneur, lu par un second lancé ensuite, le fichier n'existe plus. Un conteneur d'initialisation
   (`infisical export`) suivi d'Alertmanager ne fonctionne donc pas sans rester en vie.
3. **`configs` à contenu inline refusés sur un service `read_only`** (Compose 5.8.1 :
   « cannot create config ... in read-only service ») : les fichiers de configuration restent des
   montages du dépôt (« Preserve Repository During Deployment »), par dossier, parce que le mode Raw
   de Coolify crée chaque source de montage relative en dossier avant de copier le dépôt.
4. **CLI Infisical 0.46.4** : binaire statique, archive vérifiée contre `checksums.txt` de la
   release (pas de signature publiée) ; `infisical login --plain --silent` n'écrit rien, `run`
   fonctionne avec `HOME` en lecture seule ; `run` reste parent et transmet les signaux ; le code de
   sortie de l'application devient `1` ; `--expand=false` garde un `$` dans une valeur (vérifié avec
   `a$HOME${b}c`) ; le projet du service l'emporte sur le projet partagé pour un même nom (vérifié).
   Trivy (0.70.0, `CRITICAL,HIGH`, `--ignore-unfixed`, comme `oci.yaml`) : 0 vulnérabilité sur
   `api-infisical`, binaire Infisical compris.
5. **Coolify v4.7.13 (code lu)** : en mode normal, réseau de la ressource et `env_file: .env` ajoutés
   à chaque service ; en mode Raw, rien de tout cela, `docker compose --env-file <dossier>/.env
--project-directory <dossier>` ; le réseau de la ressource est créé s'il manque puis le proxy y
   est connecté, sans sous-réseau fixe (d'où la lecture du sous-réseau par le Caddy de NTAuth) ;
   pre-deployment command exécutée par `docker exec` dans le conteneur nommé, avant l'arrêt des
   anciens conteneurs, et son échec annule le déploiement ; post-deployment command seulement
   journalisée en cas d'échec ; retour arrière intégré limité aux images construites par Coolify.

## Proxy : pourquoi garder le Caddy de NTAuth

Le Caddy de Coolify termine TLS et ne connaît que le Caddy de NTAuth. Garder celui-ci laisse le
routage SEC-33, la limite de 1 Mio, HSTS et les en-têtes dans `deploy/caddy/routes.caddy`, partagé
avec le Caddyfile de production et donc testé par le smoke, le drill et cet essai. L'alternative,
ces règles en labels sur l'API et le web, n'a pas été déployée : elle aurait mis l'API et le web sur
le réseau du proxy de bord, obligé l'API à croire `X-Forwarded-For` de tout ce sous-réseau (le web
compris), et dupliqué les règles hors du Caddyfile ; en mode normal, Coolify y ajoute en plus ses
propres labels (`try_files {path} /index.html /index.php`, `handle_path`), faits pour un site
statique. Coût : un saut HTTP de plus sur le même hôte, non chronométré séparément ; à mesurer avec
`bun run test:load` sur le serveur Coolify (NTAUTH-125).

## Rejouer

```sh
docker compose -f ~/Dev/Personal/mailpit/compose.yaml up -d   # réseau mailpit
TRIAL_PROJECT=ntauth-coolify-trial deploy/scripts/coolify-trial.sh <commit N-1> <commit N>
```

Environ 3 minutes avec le cache de build ; le script supprime tout ce qu'il a créé (projets
Compose, volumes, réseaux, registre, images, dossier temporaire).
