# Exercice de retour arrière en CI, validé en local, 2026-12-26 (NTAUTH-145)

Le job **Migration drill** (`.github/workflows/migration-drill.yaml`) n'a pas encore tourné sur
GitHub Actions : il ne peut être déclenché que par une pull request ou `workflow_dispatch` sur le
dépôt. Il a été validé sur ce poste de deux façons : le script `deploy/scripts/rollback-drill.sh`
avec les options qu'il reçoit en CI, puis le workflow entier sous `act` (0.2.99, image
`catthehacker/ubuntu:act-latest`).

## Ce que fait le job

- Déclenché sur une pull request vers `dev`, `main` ou `rewrite/v2` qui touche
  `packages/database/migrations/**`, `package.json`, ou les fichiers de l'exercice et du
  déploiement ; une première étape le réduit à un résumé « skipped » si ni une migration, ni
  `drizzle-orm` dans le catalogue, ni ces fichiers n'ont changé. Aussi par `workflow_dispatch`
  (N-1 au choix, par défaut le premier parent).
- N-1 = la branche de base (`pull_request.base.sha`), N = le commit de fusion de la pull request :
  exactement « la base aujourd'hui » puis « la base après fusion ».
- Registre jetable sur `127.0.0.1`, secrets générés, aucun push vers GHCR, aucun secret du dépôt.
- Le drill tourne en root (`sudo`) : `preflight.sh` lit les secrets et veut ceux de l'API et du
  worker à l'uid 1000 (`bun`), alors que le runner GitHub est l'uid 1001 ; le drill les lui donne
  (`chown` par un conteneur), comme le compte de déploiement du VPS les possède.
- Cache BuildKit local (builder `docker-container`, `actions/cache` sur le SHA de N-1) : seul le
  build de N-1 l'écrit, la poussée suivante de la même pull request le trouve entier.
- Échec si N-1 ne tourne pas sur le schéma N (connexion, job email écrit, worker qui réclame les
  jobs, aucune erreur `42703` ou `42P01`) ou si un schéma autre que celui de N reste après le retour
  arrière ou la migration qui échoue (`pg_dump --schema-only` et table des migrations comparés à
  ceux de N). Résumé (commits, migrations ajoutées, durées, indisponibilités) dans
  `$GITHUB_STEP_SUMMARY`.

## Mesures (poste i7-13700HX, BuildKit limité à 4 CPU comme un runner standard)

Couple `c0378d3` (N-1) et `9f80e57` (N, migration `job_recipient_hint`), options de la CI
(`DRILL_BUILDER`, `DRILL_CACHE_DIR`, `DRILL_SUMMARY_FILE`) :

| Étape                             | Sans cache (builder neuf) | Avec le cache de N-1 (builder neuf) |
| --------------------------------- | ------------------------: | ----------------------------------: |
| build et push de N-1              |                    69,5 s |                              34,3 s |
| build et push de N                |                    30,1 s |                              33,3 s |
| déploiement N-1 (base vide)       |                    25,5 s |                              25,5 s |
| déploiement N (migration)         |                    19,9 s |                              19,4 s |
| retour à N-1 sur le schéma N      |                    18,5 s |                              19,2 s |
| N à nouveau                       |                    19,7 s |                              18,8 s |
| migration qui échoue, puis retour |              7,6 + 12,4 s |                        8,0 + 12,3 s |
| **total**                         |            **3 min 42 s** |                      **3 min 07 s** |

Le cache pèse 820 Mo (export `mode=max` des trois cibles, dépendances comprises) ; sa
restauration par `actions/cache` prend une partie du gain sur un runner. Sur GitHub, avec des disques
et un réseau plus lents, la cible de 10 minutes laisse de la marge ; le `timeout-minutes` du job est
de 20.

Résumé écrit pour `$GITHUB_STEP_SUMMARY` (run avec cache) :

```text
### Deploy and rollback drill: passed

- N-1 `c0378d3`, N `9f80e57`
- migrations added by N: `20261226111648_job_recipient_hint`
- total: 183 s
```

## Contre-épreuves : le job échoue

Deux commits jetables, jamais poussés, sur `9f80e57` :

1. Une migration `CHECK ("recipient_hint" IS NOT NULL) NOT VALID` : le job échoue dès N
   (`worker left 1 job(s) unclaimed on N`). La contrainte bloque aussi la mise à jour des jobs écrits
   par N-1 : une telle migration casse N lui-même sur les anciennes lignes.
2. Un trigger `BEFORE INSERT` qui exige `recipient_hint` (N l'écrit toujours, N-1 jamais) : N passe,
   puis le job échoue au retour arrière, exactement sur le critère du ticket :
   `password reset job not written on N-1 on schema N (jobs 2 -> 2)`. Le schéma, lui, est bien
   resté N (`ok schema N unchanged by the rollback`).

## Sous `act`

`act pull_request` avec un événement dont `base.sha` est `5a29cbc` (tête de `rewrite/v2`), N étant
la tête de cette branche (pas de nouvelle migration, l'exercice et le déploiement changent) : la
sélection des commits, `actions/cache`, la création du builder en root et l'exercice entier ont
tourné. Deux écarts propres à `act`, sans effet sur GitHub, ont été contournés pour l'essai :
`TMPDIR` court monté à l'identique dans le conteneur (le socket de `gpg-agent` dépasse sinon
108 caractères ; `/tmp` sur un runner) et le dossier racine de Docker monté en lecture seule (le
préflight en mesure l'espace libre ; il existe sur un runner). Deux défauts trouvés ainsi sont
corrigés : les secrets au mauvais propriétaire pour un compte autre que l'uid 1000 (d'où le root et
le `chown`) et un `df` en échec qui faisait sortir `preflight.sh` sans message.

Résultat sous `act` : **job réussi** en 3 min 56 s, `actions/cache` restauré puis sauvegardé (clé
`migration-drill-<SHA de N-1>`), drill vert en 226 s (build de N-1 91,9 s sans cache, N 31,6 s).
N n'ajoutait aucune migration et seuls des scripts et des documents changeaient : aucune sonde
ratée pendant les déploiements de N et de N-1 (conteneurs vraisemblablement non recréés, mêmes
couches en cache), la migration qui échoue et son retour arrière se comportant comme plus haut.

## Rejouer

```sh
docker compose -f ~/Dev/Personal/mailpit/compose.yaml up -d   # réseau mailpit
docker buildx create --name drill --driver docker-container
DRILL_BUILDER=drill DRILL_CACHE_DIR=/tmp/drill-cache deploy/scripts/rollback-drill.sh <N-1> <N>
```
