# Test de charge local, 2026-12-25 (SEC-16)

Preuve du test de charge sur les vrais chemins d'authentification, à remplacer par la même mesure
en staging avant la mise en production (critère de sortie 8.3).

## Conditions

- Script : `tooling/load/run.ts` (fixtures `apps/api/tests/support/load-seed.ts`) : un compte, une
  organisation, un grant NTScout et une policy jetables par utilisateur virtuel ; boucle fermée,
  15 s par scénario et par niveau.
- Une instance API (`bun apps/api/src/index.ts`, `NODE_ENV=test`), PostgreSQL 18.4 et Redis 8.10 en
  conteneurs, le générateur de charge sur la même machine (24 processeurs logiques) : les chiffres
  incluent la concurrence entre générateur et serveur pour le CPU.
- Limites par sujet actives ; plafonds par IP relevés pour la mesure (tous les VU partagent
  `127.0.0.1`, comme le BFF NTScout) et limites de connexion par compte relevées pour le scénario
  sign-in, qui connecte le même compte en boucle.
- Scénarios : `sign-in` (Better Auth, hachage scrypt), `authorize+token` (session existante,
  consentement déjà donné, organisation unique), `refresh` (rotation), `policies-hit` (Bearer, cache
  Redis chaud), `policies-miss` (génération de l'organisation incrémentée avant chaque appel :
  résolution PostgreSQL).
- Seuils V1 : `effective-policies` p95 < 50 ms (hit) et < 150 ms (miss), token p95 < 300 ms,
  erreurs < 0,1 % hors `429` attendus.

## Pool de 10 connexions (défaut retenu)

- Commit: a117442 (with local changes)
- Command: bun --env-file=.env tooling/load/run.ts --vus 10,25,50 --duration 15 --pool 10
- Pool: DATABASE_POOL_MAX=10; 24 logical CPUs; 15 s per scenario and level
- Error rate (excluding 429): 0.000 % (threshold 0.1 %)
- Verdict: PASS

| Scenario        | Measure       | VUs | Requests |  Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |
| --------------- | ------------- | --: | -------: | -----: | -----: | -----: | -----: | -----: | --: | ------------- |
| sign-in         | sign-in       |  10 |     1540 |  102.7 |   90.1 |  127.5 |  134.5 |      0 |   0 |               |
| authorize+token | authorize     |  10 |     2267 |  151.1 |   32.7 |   44.3 |   50.0 |      0 |   0 |               |
| authorize+token | token         |  10 |     2267 |  151.1 |   31.9 |   45.0 |   52.3 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  10 |     5023 |  334.9 |   28.8 |   40.7 |   49.2 |      0 |   0 |               |
| policies-hit    | policies-hit  |  10 |    87400 | 5826.7 |    1.5 |    3.3 |    4.2 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  10 |    25432 | 1695.5 |    5.6 |    7.9 |    9.2 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  25 |     2799 |  186.6 |  130.6 |  172.4 |  197.0 |      0 |   0 |               |
| authorize+token | authorize     |  25 |     2952 |  196.8 |   60.7 |   77.2 |   93.1 |      0 |   0 |               |
| authorize+token | token         |  25 |     2952 |  196.8 |   65.3 |   81.5 |   97.4 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  25 |     6967 |  464.5 |   53.3 |   67.3 |   78.0 |      0 |   0 |               |
| policies-hit    | policies-hit  |  25 |   105364 | 7024.3 |    3.3 |    5.8 |    8.3 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  25 |    32323 | 2154.9 |   11.6 |   16.1 |   18.2 |      0 |   0 | ok (< 150)    |
| sign-in         | sign-in       |  50 |     3029 |  201.9 |  238.5 |  366.3 |  435.3 |      0 |   0 |               |
| authorize+token | authorize     |  50 |     3078 |  205.2 |  118.8 |  143.3 |  175.7 |      0 |   0 |               |
| authorize+token | token         |  50 |     3078 |  205.2 |  123.7 |  147.7 |  189.1 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  50 |     7076 |  471.7 |  105.8 |  127.4 |  140.0 |      0 |   0 |               |
| policies-hit    | policies-hit  |  50 |   117877 | 7858.5 |    6.0 |    9.3 |   13.3 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  50 |    33387 | 2225.8 |   22.3 |   30.4 |   34.1 |      0 |   0 | ok (< 150)    |

## Pool de 5 connexions (comparaison à 50 VU)

- Commit: a117442 (with local changes)
- Command: bun --env-file=.env tooling/load/run.ts --vus 50 --duration 15 --pool 5
- Pool: DATABASE_POOL_MAX=5; 24 logical CPUs; 15 s per scenario and level
- Error rate (excluding 429): 0.000 % (threshold 0.1 %)
- Verdict: PASS

| Scenario        | Measure       | VUs | Requests |  Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |
| --------------- | ------------- | --: | -------: | -----: | -----: | -----: | -----: | -----: | --: | ------------- |
| sign-in         | sign-in       |  50 |     2732 |  182.1 |  264.6 |  403.5 |  463.4 |      0 |   0 |               |
| authorize+token | authorize     |  50 |     1832 |  122.1 |  199.2 |  304.9 |  336.1 |      0 |   0 |               |
| authorize+token | token         |  50 |     1832 |  122.1 |  197.5 |  271.3 |  309.7 |      0 |   0 | ok (< 300)    |
| refresh         | refresh       |  50 |     5199 |  346.6 |  143.0 |  176.6 |  210.6 |      0 |   0 |               |
| policies-hit    | policies-hit  |  50 |   109007 | 7267.1 |    6.7 |    9.3 |   11.5 |      0 |   0 | ok (< 50)     |
| policies-miss   | policies-miss |  50 |    24410 | 1627.3 |   30.4 |   37.7 |   41.1 |      0 |   0 | ok (< 150)    |

## Lecture

- Tous les seuils sont tenus à 10, 25 et 50 VU avec `DATABASE_POOL_MAX=10`, sans erreur ni `429`.
- Le chemin chaud de NTScout tient largement : p95 de 9 ms sur hit et 30 ms sur miss à 50 VU,
  soit plus de 7 800 req/s servies depuis le cache par un seul processus.
- Avec 5 connexions, l'échange de code atteint 271 ms de p95 à 50 VU (seuil 300 ms) et le débit
  token baisse de 40 % : le pool est le goulot sur les chemins OAuth. **Pool retenu : 10** (défaut de
  `DATABASE_POOL_MAX`), à confirmer en staging ; PostgreSQL accepte 100 connexions par défaut.
- Le sign-in est borné par le CPU (scrypt) : 200 connexions/s au plus sur cette machine.
- Reste à faire : la même mesure en staging (VPS cible), versionnée ici avec son commit.
