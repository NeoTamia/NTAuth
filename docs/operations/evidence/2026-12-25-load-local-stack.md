# Test de charge local à travers la stack de production, 2026-12-25 (SEC-16, prépare NTAUTH-125)

Passes 1 et 2 le 2026-12-25, passe 3 (limites retenues) le 2026-12-26.

**Cette mesure ne remplace pas NTAUTH-125**, qui reste ouverte jusqu'à la même mesure sur le VPS
cible (critère de sortie 8.3 : preuves SEC-16 en staging). Elle valide la commande qui servira sur le
VPS et mesure, sur un poste de développement, ce que coûtent Caddy, TLS, les images de production et
les limites de ressources de `compose.production.yaml`, absents de la preuve précédente
([`2026-12-25-load-local.md`](2026-12-25-load-local.md), un processus API en `NODE_ENV=test`).

## Conditions

- Stack : `compose.production.yaml` avec `deploy/smoke/compose.smoke.yaml` (images `api`, `worker` et
  `web` construites localement depuis `docker/Dockerfile`, CA interne de Caddy, proxy sur
  `127.0.0.1:58843`) et `deploy/smoke/compose.load.yaml`, dans le projet Compose jetable
  `ntauth-t142-load`, secrets neufs dans un dossier temporaire supprimé ensuite. `NODE_ENV=production`,
  `DATABASE_POOL_MAX=10` (défaut de la Compose), PostgreSQL 18.4, Redis 8.10, Caddy 2.11.9, Bun 1.5.0,
  Docker 29.10.1.
- Chemin mesuré : générateur, puis `https://auth-t142.ntauth.localhost:58843` (proxy Docker sur
  `127.0.0.1`), Caddy (TLS, CA interne), puis l'API sur le réseau `edge`. Pas de Nook : il
  ajouterait un second reverse proxy devant celui de la stack, et le Caddy de la stack sert déjà le
  HTTPS ; le générateur fait confiance à sa CA par `NODE_EXTRA_CA_CERTS`.
- Plafonds relevés pour la mesure, par `compose.load.yaml` uniquement : limites par IP (tous les VU
  arrivent de la même adresse vue depuis Caddy, comme le BFF NTScout) et limites de connexion par
  compte (le scénario sign-in connecte le même compte en boucle). Les autres limites par sujet restent
  actives.
- Seed : `apps/api/tests/support/load-seed.ts` lancé par le script sur la base de la stack,
  `ntauth_loadtest`, publiée sur `127.0.0.1:56732` par `compose.load.yaml` seulement (le réseau `data`
  reste interne) ; Redis de la stack sur `127.0.0.1:56779` pour les scénarios de cache miss. Le seed
  vide la base visée et refuse un nom de base sans `test` : jamais contre une base qui porte des
  données.
- Machine : 24 processeurs logiques, partagée avec d'autres travaux. Charge moyenne `/proc/loadavg`
  avant et après chaque passe : 5,95 puis 7,37 (passe 1), 6,54 puis 10,13 (passe 2). Générateur, stack
  et autres travaux se partagent le CPU.
- Scénarios et seuils identiques à la preuve précédente : `effective-policies` p95 < 50 ms (hit) et
  < 150 ms (miss), token p95 < 300 ms, erreurs < 0,1 % hors `429`.

## Commandes

```sh
export SMOKE_SECRETS_DIR=$work/secrets NODE_EXPORTER_TEXTFILE_DIR=$work/textfile
export NTAUTH_DOMAIN=auth-t142.ntauth.localhost CADDY_TLS=internal PROXY_BIND=127.0.0.1
export PROXY_HTTPS_PORT=58843 PROXY_HTTP_PORT=58880 POSTGRES_HOST_PORT=56732 REDIS_HOST_PORT=56779
export SMTP_HOST=mailpit SMTP_PORT=1025 SMTP_FROM="NTAuth <no-reply@$NTAUTH_DOMAIN>"
export API_IMAGE_DIGEST=unused WEB_IMAGE_DIGEST=unused WORKER_IMAGE_DIGEST=unused
compose=(docker compose -p ntauth-t142-load -f compose.production.yaml -f deploy/smoke/compose.smoke.yaml
  -f deploy/smoke/compose.load.yaml)
# Secrets comme deploy/scripts/smoke-production.sh, sauf database_url :
#   postgres://ntauth:<mot de passe>@postgres:5432/ntauth_loadtest
"${compose[@]}" up -d --wait --wait-timeout 300
"${compose[@]}" exec -T proxy cat /data/caddy/pki/authorities/local/root.crt > "$work/caddy-root.crt"

LOAD_DATABASE_URL="postgres://ntauth:<mot de passe>@127.0.0.1:56732/ntauth_loadtest" \
  LOAD_REDIS_URL="redis://:<mot de passe>@127.0.0.1:56779" \
  LOAD_BETTER_AUTH_SECRETS_FILE=$SMOKE_SECRETS_DIR/better_auth_secrets \
  LOAD_DATA_ENCRYPTION_KEYS_FILE=$SMOKE_SECRETS_DIR/data_encryption_keys \
  NODE_EXTRA_CA_CERTS=$work/caddy-root.crt \
  bun tooling/load/run.ts --target https://auth-t142.ntauth.localhost:58843 --vus 10,25,50 --duration 15

"${compose[@]}" down --volumes --remove-orphans
```

Sur le VPS, la même commande `bun tooling/load/run.ts --target https://<domaine de staging>` vise la
stack de staging déployée avec `compose.load.yaml` (base `ntauth_loadtest`, ports sur `127.0.0.1` du
VPS) : le générateur tourne sur le VPS, ou ailleurs avec un tunnel SSH vers ces deux ports
(`ssh -L 56732:127.0.0.1:56732 -L 56779:127.0.0.1:56779 <vps>`). PostgreSQL et Redis ne sont jamais
publiés sur une interface publique, et la stack de charge n'est pas la stack de production.

## Passe 1 (2026-12-25) : premières limites de la Compose (api 1 CPU, postgres 1,5 CPU, proxy 0,5 CPU)

- Commit: 5a28c30 (with local changes) : le code mesuré est celui du commit qui ajoute ce document
- Command: bun tooling/load/run.ts --target https://auth-t142.ntauth.localhost:58843 --vus 10,25,50 --duration 15
- Target: https://auth-t142.ntauth.localhost:58843 (issuer https://auth-t142.ntauth.localhost/api/auth); pool set by the stack; 15 s per scenario and level
- Load generator: 24 logical CPUs; load average 7.38, 6.25, 6.71 (1, 5, 15 min) at the end of the run
- Error rate (excluding 429): 0.000 % (threshold 0.1 %)
- Verdict: **FAIL**

| Scenario        | Measure       | VUs | Requests |  Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |
| --------------- | ------------- | --: | -------: | -----: | -----: | -----: | -----: | -----: | --: | ------------- |
| sign-in         | sign-in       |  10 |      226 |   15.1 |  640.1 | 1157.5 | 1294.1 |      0 |   0 |               |
| authorize+token | authorize     |  10 |     2292 |  152.8 |   28.4 |   53.7 |   70.7 |      0 |   0 |               |
| authorize+token | token         |  10 |     2292 |  152.8 |   31.4 |   56.2 |   75.4 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  10 |     4247 |  283.1 |   32.7 |   55.9 |   70.9 |      0 |   0 |               |
| policies-hit    | policies-hit  |  10 |    28866 | 1924.4 |    3.8 |   15.7 |   33.8 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  10 |     7136 |  475.7 |    7.8 |   74.7 |   79.7 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  25 |      222 |   14.8 | 1623.2 | 3228.8 | 3603.4 |      0 |   0 |               |
| authorize+token | authorize     |  25 |     1958 |  130.5 |   82.5 |  152.5 |  183.7 |      0 |   0 |               |
| authorize+token | token         |  25 |     1958 |  130.5 |   92.4 |  172.2 |  207.7 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  25 |     4942 |  329.5 |   72.7 |  112.5 |  138.5 |      0 |   0 |               |
| policies-hit    | policies-hit  |  25 |    30145 | 2009.7 |    8.3 |   40.7 |   57.1 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  25 |     7213 |  480.9 |   76.9 |   94.8 |   99.2 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  50 |      261 |   17.4 | 3302.1 | 4534.4 | 4616.8 |      0 |   0 |               |
| authorize+token | authorize     |  50 |     2392 |  159.5 |  143.6 |  207.4 |  239.3 |      0 |   0 |               |
| authorize+token | token         |  50 |     2392 |  159.5 |  160.0 |  230.1 |  268.1 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  50 |     5213 |  347.5 |  140.7 |  194.3 |  229.1 |      0 |   0 |               |
| policies-hit    | policies-hit  |  50 |    33509 | 2233.9 |   11.9 |   68.2 |   76.7 |      0 |   0 | FAIL (< 50)   |
| policies-miss   | policies-miss |  50 |     7605 |  507.0 |   99.0 |  185.3 |  195.9 |      0 |   0 | FAIL (< 150)  |

`docker stats` toutes les 20 s : l'API reste à 87 à 101 % (son plafond de 1 CPU) pendant toute la
passe ; PostgreSQL atteint 137 à 155 % (plafond 1,5) dans les relevés hors sign-in ; Caddy touche
son plafond (51 % pour 0,5 CPU) dans certains relevés.

## Passe 2 (2026-12-25) : mêmes images, plafonds CPU relevés (api 4, postgres 4, proxy 2)

Override jetable hors dépôt (`cpus` seulement), pour séparer le coût des limites de celui du proxy et
du TLS.

- Commit: 5a28c30 (with local changes) : le code mesuré est celui du commit qui ajoute ce document
- Command: bun tooling/load/run.ts --target https://auth-t142.ntauth.localhost:58843 --vus 10,25,50 --duration 15
- Target: https://auth-t142.ntauth.localhost:58843 (issuer https://auth-t142.ntauth.localhost/api/auth); pool set by the stack; 15 s per scenario and level
- Load generator: 24 logical CPUs; load average 10.13, 8.57, 7.54 (1, 5, 15 min) at the end of the run
- Error rate (excluding 429): 0.000 % (threshold 0.1 %)
- Verdict: PASS

| Scenario        | Measure       | VUs | Requests |  Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |
| --------------- | ------------- | --: | -------: | -----: | -----: | -----: | -----: | -----: | --: | ------------- |
| sign-in         | sign-in       |  10 |      814 |   54.3 |  171.8 |  303.7 |  380.8 |      0 |   0 |               |
| authorize+token | authorize     |  10 |     2342 |  156.1 |   29.7 |   41.6 |   51.3 |      0 |   0 |               |
| authorize+token | token         |  10 |     2342 |  156.1 |   32.2 |   47.0 |   58.0 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  10 |     4855 |  323.7 |   29.8 |   42.0 |   53.2 |      0 |   0 |               |
| policies-hit    | policies-hit  |  10 |    48203 | 3213.5 |    2.8 |    5.1 |    6.7 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  10 |    19152 | 1276.8 |    7.0 |   11.8 |   20.6 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  25 |      791 |   52.7 |  438.6 |  931.4 | 1199.3 |      0 |   0 |               |
| authorize+token | authorize     |  25 |     2705 |  180.3 |   62.0 |   91.7 |  125.0 |      0 |   0 |               |
| authorize+token | token         |  25 |     2705 |  180.3 |   71.2 |  105.2 |  146.1 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  25 |     5562 |  370.8 |   65.2 |   94.7 |  122.2 |      0 |   0 |               |
| policies-hit    | policies-hit  |  25 |    68754 | 4583.6 |    4.7 |   10.1 |   13.5 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  25 |    19532 | 1302.1 |   14.5 |   50.7 |   59.2 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  50 |      909 |   60.6 |  760.7 | 1671.1 | 1940.4 |      0 |   0 |               |
| authorize+token | authorize     |  50 |     2993 |  199.5 |  118.8 |  143.3 |  151.8 |      0 |   0 |               |
| authorize+token | token         |  50 |     2993 |  199.5 |  132.5 |  159.3 |  167.9 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  50 |     6048 |  403.2 |  124.2 |  151.4 |  161.5 |      0 |   0 |               |
| policies-hit    | policies-hit  |  50 |    83873 | 5591.5 |    8.2 |   15.0 |   20.6 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  50 |    19875 | 1325.0 |   32.0 |   68.0 |   76.4 |      0 |   0 | ok (< 150)    |

`docker stats` : l'API utilise 1 à 1,75 CPU sur les chemins OAuth et `effective-policies` (le
JavaScript d'un processus Bun reste sur un cœur), 4 CPU pendant le sign-in (scrypt sur le pool de
threads) ; PostgreSQL monte jusqu'à 4 CPU hors sign-in ; Caddy jusqu'à 1,3 CPU.

## Passe 3 (2026-12-26) : limites retenues par le propriétaire (api 2 CPU, postgres 2 CPU, proxy 0,5 CPU)

Décision du 2026-12-26 : `cpus: 2` pour `api` et `postgres` dans `compose.production.yaml`, sans aller
plus haut ; mémoire inchangée. Même procédure, mêmes seuils, même machine, nettement moins chargée
que la veille : `/proc/loadavg` 2,40 avant la passe, 7,94 après.

- Commit: c0378d3 (with local changes) : le code mesuré est celui du commit qui ajoute cette passe
- Command: bun tooling/load/run.ts --target https://auth-t142.ntauth.localhost:58843 --vus 10,25,50 --duration 15
- Target: https://auth-t142.ntauth.localhost:58843 (issuer https://auth-t142.ntauth.localhost/api/auth); pool set by the stack; 15 s per scenario and level
- Load generator: 24 logical CPUs; load average 7.94, 4.42, 2.37 (1, 5, 15 min) at the end of the run
- Error rate (excluding 429): 0.000 % (threshold 0.1 %)
- Verdict: **FAIL** (seul `policies-hit` à 50 VU : 50,9 ms au p95 pour un seuil de 50)

| Scenario        | Measure       | VUs | Requests |  Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |
| --------------- | ------------- | --: | -------: | -----: | -----: | -----: | -----: | -----: | --: | ------------- |
| sign-in         | sign-in       |  10 |      535 |   35.7 |  272.5 |  461.1 |  608.6 |      0 |   0 |               |
| authorize+token | authorize     |  10 |     2787 |  185.8 |   23.3 |   30.9 |   36.5 |      0 |   0 |               |
| authorize+token | token         |  10 |     2787 |  185.8 |   29.3 |   37.9 |   44.6 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  10 |     5506 |  367.1 |   26.7 |   34.9 |   42.5 |      0 |   0 |               |
| policies-hit    | policies-hit  |  10 |    34386 | 2292.4 |    3.0 |    7.2 |   35.6 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  10 |    11090 |  739.3 |    6.6 |   59.1 |   65.1 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  25 |      482 |   32.1 |  750.6 | 1333.1 | 1462.7 |      0 |   0 |               |
| authorize+token | authorize     |  25 |     2558 |  170.5 |   60.9 |   86.1 |   99.5 |      0 |   0 |               |
| authorize+token | token         |  25 |     2558 |  170.5 |   81.7 |  111.1 |  131.4 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  25 |     5500 |  366.7 |   67.3 |   88.4 |  100.4 |      0 |   0 |               |
| policies-hit    | policies-hit  |  25 |    41153 | 2743.5 |    5.7 |   40.9 |   48.3 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  25 |    11501 |  766.7 |   12.7 |   82.9 |   87.4 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  50 |      553 |   36.9 | 1402.7 | 2407.2 | 3098.5 |      0 |   0 |               |
| authorize+token | authorize     |  50 |     3023 |  201.5 |  109.3 |  132.4 |  147.5 |      0 |   0 |               |
| authorize+token | token         |  50 |     3023 |  201.5 |  138.8 |  167.2 |  185.1 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  50 |     5944 |  396.3 |  125.5 |  155.4 |  169.1 |      0 |   0 |               |
| policies-hit    | policies-hit  |  50 |    47830 | 3188.7 |    9.7 |   50.9 |   58.5 |      0 |   0 | FAIL (< 50)   |
| policies-miss   | policies-miss |  50 |    11485 |  765.7 |   83.6 |   98.9 |  104.0 |      0 |   0 | ok (< 150)    |

`docker stats` toutes les 15 s : l'API à 200 % (son plafond) pendant le sign-in, 90 à 115 % ailleurs
(un fil JavaScript) ; PostgreSQL à 135 à 205 % (plafond 2) hors sign-in ; Caddy à 51 % (plafond
0,5) dans un relevé des phases `effective-policies`. Mémoire au plus haut : API 190 Mio (limite
512 Mio), PostgreSQL 146 Mio (limite 1 Gio), Caddy 37 Mio (128 Mio), Redis 36 Mio (192 Mio) : aucune
limite mémoire à revoir.

## Lecture

- Aucune erreur ni `429` dans les trois passes : le chemin complet (Caddy, TLS, en-têtes
  `X-Forwarded-*`, cookies `__Secure-`, issuer public) fonctionne sous charge en `NODE_ENV=production`.
- **Avec les premières limites (1 et 1,5 CPU), les seuils `effective-policies` ne tiennent pas à
  50 VU** (hit 68 ms, miss 185 ms au p95) ; ils tiennent à 10 et 25 VU, et le token
  tient partout (230 ms à 50 VU). L'API plafonne à 1 CPU et PostgreSQL à 1,5 CPU : ce sont ces
  plafonds, pas le code ni le proxy, qui cèdent.
- Plafonds relevés, tout passe à 50 VU, avec de la marge sauf le cache miss (68 ms pour 150) : le coût
  du proxy et du TLS reste dans les seuils (hit 15 ms au p95 contre 9 ms sans proxy dans la preuve
  précédente, débit 5 600 req/s contre 7 900).
- Sign-in, sans seuil SEC-16 : 15 connexions/s avec 1 CPU (p95 de 1,2 s à 10 VU, 4,5 s à 50 VU),
  60/s avec 4 CPU. scrypt est volontairement coûteux ; le plafond de 1 CPU le rend lent dès 10
  connexions simultanées.
- **Avec les limites retenues (2 et 2 CPU), 50 VU échoue encore, de justesse** : `policies-hit` à
  50,9 ms au p95 pour 50 ; le cache miss (98,9 ms) et le token (167 ms) passent, et tout passe à 10
  et 25 VU. Le JavaScript de l'API tient sur un cœur ; Caddy touche son plafond de 0,5 CPU sur ces
  phases. Les limites ne sont pas montées plus haut (décision du propriétaire).
- La mesure qui compte reste NTAUTH-125, sur le VPS cible, qui doit avoir **au moins 4 vCPU** : API 2,
  PostgreSQL 2, plus Caddy, Redis, le worker, la supervision et le système (`deploy/README.md`).
- Rien de ceci ne vaut mesure de staging : réseau local, machine partagée, générateur sur l'hôte.
