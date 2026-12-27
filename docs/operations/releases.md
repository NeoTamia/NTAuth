# Publication : images signées et packages npm

## Images OCI (`.github/workflows/oci.yaml`)

Un tag Release Please `api-v*`, `web-v*` ou `worker-v*` publie l'image de l'application sur GHCR
(`ghcr.io/neotamia/ntauth-<app>`), après `bun run check` et le scan Trivy. Chaque image publiée porte :

- un SBOM SPDX et une provenance SLSA (`mode=max`) attachés par BuildKit (`sbom: true`,
  `provenance`) ;
- une signature cosign **keyless** : certificat Fulcio au nom du workflow, délivré sur le jeton OIDC
  GitHub du job, inscrit dans le journal public Rekor. Aucune clé à garder ni à faire tourner ;
- une attestation cosign du SBOM (`spdxjson`), signée de la même façon ; le SBOM est aussi gardé
  90 jours comme artefact du run (`sbom-<app>-<sha>`).

Le job vérifie la signature et l'attestation avant de finir. Avant un déploiement, vérifier le digest
référencé dans `deploy/production.env` (cosign 3.x) :

```sh
image=ghcr.io/neotamia/ntauth-api@sha256:<digest>
identity='^https://github\.com/NeoTamia/NTAuth/\.github/workflows/oci\.yaml@refs/tags/api-v'
issuer=https://token.actions.githubusercontent.com
cosign verify --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" "$image"
cosign verify-attestation --type spdxjson --certificate-identity-regexp "$identity" \
  --certificate-oidc-issuer "$issuer" "$image" | jq -r '.payload' | base64 -d | jq '.predicate.packages | length'
```

Une image construite depuis une branche (`workflow_dispatch`) est signée avec l'identité
`...oci.yaml@refs/heads/<branche>` : le motif `@refs/tags/<app>-v` ci-dessus la refuse, et seule une
image de release doit aller en production.

## Packages npm (`.github/workflows/npm-release.yaml`)

`@neotamia/permissions` et `@neotamia/elysia-auth`, sous licence `GPL-3.0-only`, sont publiés sur npm
(registre principal, avec provenance) et sur GitHub Packages (miroir), avec **le même tarball**.

- **En pause** (décision du propriétaire du 2026-12-25 : pas de publication npm pour l'instant,
  l'organisation `@neotamia` existe déjà sur npmjs.com) : le workflow ne se lance qu'à la main, en
  dry run. Pour publier, remettre le déclencheur `push.tags` commenté en tête du workflow, après les
  réglages ci-dessous. Une version taguée pendant la pause n'est pas publiée d'elle-même : la
  suivante le sera.
- Déclencheurs, une fois réactivé : les tags Release Please `permissions-v*` et `elysia-auth-v*`. Une release qui
  touche les deux packages crée deux tags sur le même commit, donc deux runs, exécutés l'un après
  l'autre (`concurrency`). Le premier publie tous les packages tagués sur le commit, **permissions
  d'abord** (elysia-auth en épingle la version exacte) ; le second les trouve publiés et ne fait rien.
- `bun run check` et `bun test tooling/release`, puis `tooling/release/publish.ts` : chaque package est
  empaqueté une fois (`bun run release:pack`, octets reproductibles), le tag doit correspondre à la
  version de `package.json`, `0.0.0` est refusé, et une dépendance `@neotamia/*` doit déjà être sur
  npm.
- Pour chaque registre : version absente, publication puis contrôle de `dist.integrity` ; version
  présente avec la même intégrité, rien à faire (relance après un échec partiel) ; version présente
  avec une autre intégrité, refus.
- Un lancement manuel (`workflow_dispatch`) est un dry run : contenu des tarballs vérifié, rien
  publié.

### Réglages du propriétaire, avant la première publication

1. **npm** : l'organisation `@neotamia` existe sur npmjs.com. Pour chaque package,
   configurer un _trusted publisher_ GitHub Actions : dépôt `NeoTamia/NTAuth`, workflow
   `npm-release.yaml`, environnement `npm-release`. La publication passe alors par OIDC, sans token.
   Si npm refuse de configurer le trusted publisher d'un package qui n'existe pas encore, créer pour
   la première version un token granulaire limité à la publication de `@neotamia/*`, de courte
   durée, en secret de dépôt `NPM_TOKEN` ; le supprimer dès le trusted publisher configuré, puis
   cocher « Require two-factor authentication and disallow tokens » dans les réglages de publication
   des deux packages.
2. **GitHub** : environnement `npm-release` (créé au premier run s'il n'existe pas) avec des
   reviewers obligatoires et une règle de déploiement limitée aux tags `permissions-v*` et
   `elysia-auth-v*`. Le miroir GitHub Packages utilise le `GITHUB_TOKEN` du job
   (`packages: write`) : aucun secret à créer. Après la première publication, lier les deux packages
   au dépôt et les passer en visibilité publique dans les réglages de l'organisation si besoin.
3. **GHCR** : rien de nouveau pour la signature (keyless). Vérifier que les packages
   `ntauth-api`, `ntauth-web` et `ntauth-worker` autorisent l'écriture par ce dépôt.
