# NTAuth v2 : spike S0 (compatibilité de la stack)

Date : 2026-12-25. Étape S0 de `ntauth-v2-spec.md` (6.2). Verdict D7 en fin de document.

Base : archive de `NeoTamia/monorepo-template` `origin/dev` (`bac5479`, avec `packages/api-client`),
extraite dans `/home/alwyn974/Dev/NeoTamia/.pocs/ntauth-spike-s0/` (dossier jetable). Deux apps de spike
ajoutées au workspace : `apps/spike17` (Better Auth 1.7.32) et `apps/spike16` (Better Auth 1.6.26).
Infrastructure dédiée : `ntauth-spike-pg` (PostgreSQL 18.7, `127.0.0.1:55532`) et `ntauth-spike-redis`
(Redis 8.12.2, `127.0.0.1:56390`), supprimés en fin de spike avec leurs volumes. Secrets générés à chaque
exécution (`randomBytes(32)`), jamais affichés ; aucun `.env` lu.

Fichiers du spike utiles pour S6 (dans `apps/spike17/src/`) : `auth.ts` (configuration), `server.ts`
(montage Elysia + liste blanche), `flow.ts` (flux complet authorization code + PKCE), `main.ts`
(seed + flux + journal des hooks), `rotate.ts` (rotation du secret), `paths.ts` (montage et SEC-17),
`redis.ts` et `redis-restart.ts`.

## Versions exactes testées

| Composant                                                                                 | Version                                                                          | Source                            |
| ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- | --------------------------------- |
| Bun                                                                                       | 1.5.0 (`9749a871a`)                                                              | template                          |
| TypeScript                                                                                | 7.1.2 (`bun check`)                                                              | catalogue du template             |
| Elysia                                                                                    | 2.0.0-rc.11                                                                      | catalogue du template             |
| drizzle-orm / drizzle-kit                                                                 | 1.0.0-rc.6 / 1.0.0-rc.6                                                          | catalogue du template             |
| postgres (postgres.js)                                                                    | 4.3.0                                                                            | catalogue du template             |
| better-auth, @better-auth/oauth-provider, @better-auth/drizzle-adapter, @better-auth/core | 1.7.32 (`latest` npm au 2026-12-25)                                              | ajouté                            |
| better-call / @better-auth/utils / @better-fetch/fetch                                    | 1.4.6 / 0.5.3 / 1.3.3                                                            | pairs requis par 1.7.32           |
| better-auth et plugins (comparaison)                                                      | 1.6.26 (better-call 1.3.7, utils 0.4.2, fetch 1.3.1)                             | ajouté                            |
| CLI de génération                                                                         | `auth@1.7.32` et `auth@1.6.26` (le paquet `@better-auth/cli` est figé en 1.4.21) | bunx                              |
| jose                                                                                      | 6.3.1                                                                            | vérification côté resource server |
| redis (paquet npm, repli)                                                                 | 6.4.0                                                                            | comparaison seulement             |

Remarques sur le linker isolé : `@better-auth/oauth-provider` déclare `better-auth`, `better-call`,
`@better-auth/core`, `@better-auth/utils` et `@better-fetch/fetch` en `peerDependencies`. Avec
`linker = "isolated"`, ils doivent être déclarés explicitement dans `apps/api/package.json` (et donc dans
le catalogue), sinon la résolution échoue. `@better-auth/drizzle-adapter` doit aussi être déclaré
(import direct de `relations-v2`, voir point 3).

## 1. Compatibilité générale Bun 1.5 + Elysia 2 rc + Drizzle 1 rc + Better Auth

**Résultat : vert avec 1.7.32, orange avec 1.6.26.**

- 1.7.32 : `peerDependencies` de `better-auth` et de `@better-auth/drizzle-adapter` :
  `drizzle-orm: "^0.45.2 || >=1.0.0-rc.1 <2.0.0"`, `drizzle-kit: ">=0.31.4 || >=1.0.0-beta.1"`. Drizzle 1 rc
  est officiellement supporté. Flux complet vert, `bun check` (TS 7) sans erreur et sans `any` sur les
  options du plugin.
- 1.6.26 : `peerDependencies` `drizzle-orm: "^0.45.2"` uniquement. Le flux complet passe quand même au
  runtime, mais seulement après avoir corrigé à la main le schéma généré (`relations` n'existe plus à la
  racine de `drizzle-orm` 1.0 : il faut `import { relations } from "drizzle-orm/_relations"`), et
  `drizzle({ client, schema })` ne type plus (cast nécessaire). C'est un fonctionnement hors contrat.
  Autres manques 1.6.26 bloquants pour la spec : pas de `jti` dans l'access token (la révocation par
  `jti` de `oauth_token_revocations` ne marche pas sans claim custom), pas de `typ: at+jwt`, pas de
  `isContinuation` dans `postLogin.shouldRedirect`. Au premier démarrage, deux clés JWKS ont été créées
  (course sur la création paresseuse) ; une seule avec 1.7.32.

## 2. Montage du handler Better Auth sous Elysia 2

**Résultat : vert, les deux formes fonctionnent.**

```ts
// Forme retenue : liste blanche explicite (SEC-17), tout le reste de /api/auth répond 404.
app.all("/api/auth/*", ({ request, status }) => {
  const path = new URL(request.url).pathname.slice("/api/auth".length);
  if (!allowed.has(path)) return status(404, { code: "NOT_FOUND" });
  return auth.handler(request);
});
// Forme simple, à ne pas utiliser : app.mount(auth.handler) expose tout Better Auth.
```

Mesures (`paths.ts`, 1.7.32, `disableSignUp: true`, `allowDynamicClientRegistration: false`) :

| Chemin                                                            | `.mount(auth.handler)`                    | `.all()` + liste blanche |
| ----------------------------------------------------------------- | ----------------------------------------- | ------------------------ |
| `GET /get-session`, `/jwks`, `/.well-known/openid-configuration`  | 200                                       | 200                      |
| `GET /ok`                                                         | 200                                       | 404                      |
| `POST /sign-up/email`                                             | 400 (route présente, inscription refusée) | 404                      |
| `POST /oauth2/register`                                           | 403                                       | 404                      |
| `POST /oauth2/introspect`                                         | 415 (route présente)                      | 404                      |
| `POST /send-verification-email`, `/verify-email`, `/change-email` | 400                                       | 404                      |
| `GET /oauth2/public-client`                                       | 400                                       | 404                      |

Écarts à noter :

- `disableSignUp` et `allowDynamicClientRegistration: false` ne suppriment pas les routes : seule la
  liste blanche donne les `404` exigés par SEC-17. La liste de 1.5 est confirmée comme nécessaire.
- La découverte OIDC servie par Better Auth annonce `introspection_endpoint` même si la route est bloquée :
  NTAuth doit filtrer le document (option `advertisedMetadata` ou réécriture dans son handler discovery).
- `GET /.well-known/openid-configuration` à la racine n'est pas servi par le handler (404) : la route de
  compatibilité de 1.5 doit être ajoutée par NTAuth (helper exporté `oauthProviderOpenIdConfigMetadata`).
- `/oauth2/token` refuse le JSON (`415`) : `application/x-www-form-urlencoded` seulement, conforme RFC 6749.

## 3. Adapter Drizzle 1 et schéma généré

**Résultat : vert, à condition d'utiliser l'entrée `relations-v2`.**

```ts
import { drizzleAdapter } from "@better-auth/drizzle-adapter/relations-v2";
import * as schema from "./auth-schema"; // généré, exporte authRelations
export const db = drizzle({ client, relations: schema.authRelations }); // Drizzle 1 : `relations`, pas `schema`
betterAuth({ database: drizzleAdapter(db, { provider: "pg", schema }), ... });
```

- Avec `better-auth/adapters/drizzle` (entrée par défaut), `bunx auth@1.7.32 generate` émet un schéma avec
  `import { relations } from "drizzle-orm"`, qui plante à l'import sous Drizzle 1 (`Export named
'relations' not found`). Avec l'adapter `relations-v2`, le générateur émet `defineRelationsPart(...)`
  (RQB v2), les colonnes étant identiques.
- `drizzle-kit generate` puis `migrate` passent sur PostgreSQL 18 ; le flux complet passe aussi après
  conversion de toutes les colonnes `timestamp` en `timestamptz` et ajout des colonnes d'extension
  `user.status` et `session.mfa_verified_until` (schéma 3.5). Les colonnes d'extension n'ont été testées
  qu'au niveau SQL : en S5, les déclarer aussi dans `user.additionalFields` / `session.additionalFields`
  (`input: false`) pour que les types Better Auth les connaissent.

### Comparaison avec la section 3.5 (générateur 1.7.32, adapter `relations-v2`, casse snake par défaut)

Noms de tables : Better Auth génère des noms **au singulier**. La spec utilise le pluriel pour OAuth.

| Spec 3.5                                             | Généré 1.7.32                                                       |
| ---------------------------------------------------- | ------------------------------------------------------------------- |
| `user`, `session`, `account`, `verification`, `jwks` | identiques                                                          |
| `oauth_clients`                                      | `oauth_client`                                                      |
| `oauth_access_tokens`                                | `oauth_access_token`                                                |
| `oauth_refresh_tokens`                               | `oauth_refresh_token`                                               |
| `oauth_consents`                                     | `oauth_consent`                                                     |
| (absente)                                            | `oauth_resource`, `oauth_client_resource`, `oauth_client_assertion` |

Colonnes présentes dans 1.7.32 et absentes de 3.5 :

| Table                 | Colonnes manquantes dans la spec                                                                                                                                                                             |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `jwks`                | `alg`, `crv`                                                                                                                                                                                                 |
| `oauth_client`        | `client_discovery_id`, `client_credentials_scopes` (text[] défaut `{}`), `backchannel_logout_uri`, `backchannel_logout_session_required`, `application_type`, `jwks`, `jwks_uri`, `dpop_bound_access_tokens` |
| `oauth_refresh_token` | `authorization_code_id`, `resources`, `requested_user_info_claims`, `rotated_at`, `rotation_replay_response`, `rotation_replay_expires_at`, `confirmation` (jsonb)                                           |
| `oauth_access_token`  | `authorization_code_id`, `resources`, `requested_user_info_claims`, `revoked`, `confirmation`                                                                                                                |
| `oauth_consent`       | `resources`, `requested_user_info_claims`                                                                                                                                                                    |

Colonnes de 3.5 absentes de 1.7.32 : `oauth_clients.public` et `oauth_clients.type` (présentes en 1.6.26,
supprimées en 1.7 ; `application_type` remplace `type`). La spec 3.5 a manifestement été écrite d'après
le modèle 1.6.

Autres différences (sans impact fonctionnel constaté) :

- types : le générateur produit `timestamp` sans fuseau et `created_at` sans défaut ; `timestamptz` +
  `defaultNow()` de la spec fonctionnent (testé). Better Auth renseigne toujours les dates lui-même ;
- `oauth_client.user_id` : `on delete cascade` généré contre `set null` dans la spec (choix NTAuth possible,
  à garder) ; `oauth_client.disabled` est nullable avec défaut `false` ;
- index : noms générés en camelCase (`session_userId_idx`, `oauthRefreshToken_clientId_idx`...), sans
  importance pour Better Auth ; les index et contraintes supplémentaires de la spec restent valables ;
- `oauth_client_resource.resource_id` référence `oauth_resource.identifier` (pas `id`).

## 4. `postLogin.shouldRedirect` et `consentReferenceId` : moment exact des appels

**Résultat : vert, mais `consentReferenceId` ne reçoit ni le client ni la requête.**

Journal mesuré (`main.ts`, 1.7.32, un flux complet, client sans `skip_consent`) :

| #   | Requête HTTP                                               | Hook appelé                                                                                                                                                                       | Contexte observé                                                                                                   |
| --- | ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| 1   | `GET /oauth2/authorize` sans session                       | aucun                                                                                                                                                                             | `302` vers `/sign-in?<oauth_query>`                                                                                |
| 2   | `POST /sign-in/email` avec `oauth_query`                   | `postLogin.shouldRedirect` (hook _after_ du sign-in, qui relance `authorize`)                                                                                                     | `isContinuation: false` ; réponse JSON `{ redirect: true, url: "/select-organization?<oauth_query>" }`             |
| 3   | page `/select-organization` (NTAuth)                       | aucun                                                                                                                                                                             | NTAuth enregistre le contexte d'organisation                                                                       |
| 4   | `POST /oauth2/continue` `{ postLogin: true, oauth_query }` | `shouldRedirect` puis `consentReferenceId`                                                                                                                                        | `isContinuation: true` ; pas de consentement trouvé : redirection `/consent?...&ba_pl=<session id>`                |
| 5   | `POST /oauth2/consent` `{ accept: true, oauth_query }`     | `consentReferenceId` (avant écriture de `oauth_consent.reference_id`), puis `consentReferenceId` à nouveau (relance interne d'`authorize`, qui stocke `referenceId` dans le code) | `shouldRedirect` **n'est pas** rappelé : `ba_pl` = id de session le court-circuite                                 |
| 6   | `POST /oauth2/token` (code)                                | `customAccessTokenClaims`                                                                                                                                                         | reçoit `referenceId` (l'organisation), `scopes`, `resources`, `user`, `metadata` ; pas de `sessionId`              |
| 7   | `POST /oauth2/token` (refresh)                             | `customAccessTokenClaims` uniquement                                                                                                                                              | `referenceId` relu depuis `oauth_refresh_token.reference_id` ; `consentReferenceId` n'est jamais appelé au refresh |

Conséquences pour la spec :

- `consentReferenceId({ user, session, scopes })` ne reçoit pas le `client_id` ni la requête. Le contexte
  de la requête est lisible avec `getOAuthProviderState()` (exporté par `@better-auth/oauth-provider`, état
  par requête), dont `query` contient la requête **sans** `sig`, `exp`, `ba_iat`, `ba_pl` :

  ```ts
  consentReferenceId: async ({ session }) => {
    const query = new URLSearchParams((await getOAuthProviderState())?.query ?? "");
    const context = await findAuthorizationContext(session.id, query.get("client_id"), requestKey(query));
    if (!context) throw new APIError("FORBIDDEN", { error: "access_denied" }); // jamais de repli sur un paramètre client
    return context.organizationId;
  },
  ```

- `requestHash` ne peut pas inclure `sig` (absent de l'état exposé aux hooks). Clé mesurée stable sur les
  5 appels et sur la page `/select-organization` : SHA-256 de la requête canonique (paramètres triés) après
  retrait de `sig`, `exp`, `ba_iat`, `ba_pl`, `ba_param` et `prompt`. Le paramètre `state` du client la rend
  propre à chaque autorisation.
- La revérification membership + organisation + grant au refresh doit se faire dans
  `customAccessTokenClaims` (seul hook appelé), ce que 7.1 prévoit déjà.
- `shouldRedirect` est aussi appelé pour toute nouvelle autorisation d'une session déjà ouverte (étape 2
  sans le sign-in) ; il reçoit `headers`, `user`, `session`, `scopes`, `isContinuation`.
- 1.6.26 : même séquence, sans `isContinuation` (le hook ne sait pas s'il est rappelé après la page).

## 5. Format de `oauth_query` et reprise après sign-in

**Résultat : vert.**

Format (1.7.32 ; 1.6.26 identique hormis l'absence de `resource` dans la requête conservée) :

```text
response_type=code&redirect_uri=...&scope=...&state=...&client_id=...&code_challenge=...
&code_challenge_method=S256&nonce=...&resource=urn%3Aneotamia%3Aservice%3Antscout
&exp=<unix secondes>&ba_iat=<unix millisecondes>
&ba_param=<nom signé 1>&ba_param=<nom signé 2>...   (liste triée des paramètres couverts, ba_param inclus)
[&ba_pl=<id de session>]                           (seulement vers /consent après postLogin)
&sig=<base64url HMAC-SHA256>
```

- `sig` = HMAC-SHA256 de la requête canonique (paires triées par clé puis valeur), clé = secret Better Auth
  **courant** (`secrets[0]` ou `BETTER_AUTH_SECRET`). Vérification : `verifyOAuthQueryParams(query, secret)`
  (exporté), comparaison en temps constant, refus si `exp` dépassé.
- Durée : `signedQueryExpiresIn ?? codeExpiresIn ?? 600` s. Si NTAuth fixe `codeExpiresIn: 300` (SEC-21),
  il faut poser `signedQueryExpiresIn: 600` explicitement, sinon un utilisateur qui reste plus de 5 min sur
  `/sign-in` échoue.
- Reprise : la page envoie `oauth_query` (la query de sa propre URL, telle quelle) dans le corps de
  `POST /api/auth/sign-in/email` (le plugin client `oauthProviderClient()` le fait automatiquement depuis
  `window.location.search`). Un hook _before_ vérifie la signature (`400 invalid_signature` sinon) et pose
  l'état ; le hook _after_ relance `authorize`. Réponse : JSON `{ redirect: true, url }` pour un `fetch`,
  `302` si la requête est une navigation (`sec-fetch-mode: navigate` ou `accept: text/html`).
- `/oauth2/continue` et `/oauth2/consent` lisent la requête uniquement depuis `oauth_query` du corps
  (jamais depuis un cookie).
- Réponse d'autorisation : `redirect_uri?code=...&state=...&iss=<issuer>` (RFC 9207 confirmé).

## 6. Client Redis

**Résultat : vert avec `Bun.RedisClient`, le paquet `redis` est inutile.**

```ts
const LIMIT = `local c = redis.call('INCR', KEYS[1]) if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return {c, redis.call('PTTL', KEYS[1])}`;
const [count, ttlMs] = (await redis.send("EVAL", [LIMIT, "1", key, "60000"])) as [number, number];
```

- `send("EVAL", ...)` : `[1,60000]` puis `[2,59999]` ; `SCRIPT LOAD` + `EVALSHA` : OK ; `NOSCRIPT` remonte
  en exception exploitable (repli `EVAL`) ; 200 `EVAL` concurrents sur la même clé : compteur exact (200).
- Redis arrêté ou redémarré : l'appel échoue immédiatement (`ERR_REDIS_CONNECTION_CLOSED`, 0 ms), puis le
  client se reconnecte seul (PONG 1,5 s après `docker restart`). Compatible avec le repli mémoire du
  limiter et SEC-28.
- `MULTI`/`EXEC` passe mais partage la connexion multiplexée du client : à éviter, l'atomicité passe par
  des scripts Lua.
- `redis@6.4.0` fonctionne aussi sous Bun (`eval` OK) ; aucune raison de l'ajouter.

## 7. Rotation de `BETTER_AUTH_SECRET`

**Résultat : orange, procédure obligatoire. Un changement brut du secret coupe l'émission de tokens.**

Mesures (`rotate.ts`, 1.7.32, même base, redémarrage de l'instance avec un autre secret) :

| Scénario                                               | Cookie de session existant                                          | `/jwks` | Refresh (signature d'un JWT)              | `oauth_query` signée avant | Nouveau flux complet             |
| ------------------------------------------------------ | ------------------------------------------------------------------- | ------- | ----------------------------------------- | -------------------------- | -------------------------------- |
| `secret` A remplacé par B                              | invalide (`get-session` = `null`, la ligne `session` reste en base) | 200     | **500** (`Failed to decrypt private key`) | `400 invalid_signature`    | **échec** (500 au token)         |
| `secret: A` + `secrets: [{2,B},{1,A}]`                 | invalide                                                            | 200     | 200                                       | `400 invalid_signature`    | OK                               |
| `secrets: [{1,A}]` dès le départ, puis `[{2,B},{1,A}]` | invalide                                                            | 200     | 200                                       | `400 invalid_signature`    | OK                               |
| puis `[{2,B}]` (v1 retirée)                            | invalide                                                            | 200     | échec                                     | `400 invalid_signature`    | **échec** (clé privée illisible) |

Constats :

- La clé privée JWKS est chiffrée avec le secret (`jwks.private_key` = enveloppe JSON) ; `secrets`
  (ou `BETTER_AUTH_SECRETS=2:...,1:...`) permet de la déchiffrer avec une ancienne version.
  Better Auth **ne rechiffre pas** les clés existantes : une version ne peut être retirée qu'une fois
  toutes les clés chiffrées avec elle sorties de `jwks`.
- Les cookies de session et les `oauth_query` sont signés avec le seul secret courant (pas de liste de
  vérification) : toute rotation déconnecte tous les utilisateurs et invalide les autorisations en cours
  (au plus `signedQueryExpiresIn`). Les sessions restent en base (elles expirent ou sont purgées).
- Les access tokens déjà émis restent vérifiables (JWKS publique inchangée) et les refresh tokens restent
  utilisables tant que la clé privée est lisible.

Procédure à documenter (SEC-15) : déployer dès le départ en `BETTER_AUTH_SECRETS=1:<s1>` ; pour tourner,
`2:<s2>,1:<s1>` (déconnexion générale annoncée), puis rotation de la clé de signature (P9) ; retirer `1:`
seulement quand plus aucune ligne `jwks` chiffrée en v1 n'existe (après la grâce de 24 h). Hypothèse non
testée : la signature n'utilisant que la clé la plus récente, l'ancienne clé publiée n'aurait plus besoin
d'être déchiffrée après la rotation ; à vérifier en L4 avant de raccourcir le délai.

## 8. Flux authorization code + PKCE de bout en bout

**Résultat : vert sur 1.7.32 (et 1.6.26), sur un vrai listener HTTP Elysia, montage `all` et `mount`.**

Configuration minimale (extrait de `apps/spike17/src/auth.ts`) :

```ts
betterAuth({
  baseURL,
  basePath: "/api/auth",
  secret,
  database: drizzleAdapter(db, { provider: "pg", schema }),
  emailAndPassword: { enabled: true, disableSignUp: true },
  session: { cookieCache: { enabled: false } },
  disabledPaths: ["/token"],
  plugins: [
    jwt({ jwks: { keyPairConfig: { alg: "ES256" } }, disableSettingJwtHeader: true }),
    oauthProvider({
      loginPage: "/sign-in",
      consentPage: "/consent",
      scopes: ["openid", "profile", "email", "offline_access", "ntscout:access"],
      grantTypes: ["authorization_code", "refresh_token"],
      allowDynamicClientRegistration: false,
      resources: ["urn:neotamia:service:ntscout"],
      postLogin: { page: "/select-organization", shouldRedirect, consentReferenceId },
      customAccessTokenClaims: async ({ referenceId }) => ({ organization_id: referenceId, service: "ntscout" }),
    }),
  ],
});
```

Déroulé mesuré : authorize `302` vers `/sign-in` ; sign-in avec `oauth_query` ; `/select-organization` ;
`/oauth2/continue` ; `/oauth2/consent` ; callback avec `state` identique et `iss` ; échange du code avec
`code_verifier` (client public, sans secret) ; `200` avec `access_token`, `id_token`, `refresh_token`,
`expires_in: 3600`. Vérification avec `jose` contre `/api/auth/jwks` (`algorithms: ["ES256"]`,
`issuer: <origine>/api/auth`, `audience: urn:neotamia:service:ntscout`) : OK.

Access token obtenu (1.7.32) : en-tête `{ typ: "at+jwt", alg: "ES256", kid }` ; claims `iss`, `sub`,
`aud`, `azp`, `client_id`, `scope`, `sid`, `jti`, `iat`, `exp`, `organization_id`, `service`.
ID token : `nonce` correct, `at_hash`, `auth_time`, `acr`. Refresh : rotation OK, mêmes
`organization_id` et `sid` ; rejeu de l'ancien refresh : `400 invalid_grant` et révocation de la famille
(le refresh suivant, pourtant récent, échoue aussi).

Écarts avec la spec :

- `validAudiences` (1.6) n'existe plus en 1.7 : l'audience est une ressource persistée (`resources` en
  option, table `oauth_resource`), et par défaut le client doit être lié à la ressource
  (`oauth_client_resource`) sinon `authorize` renvoie `invalid_target`. Le seed NTScout doit créer le lien
  (`resources: [...]` à la création admin).
- `aud` est un tableau `[ "urn:neotamia:service:ntscout", "<issuer>/oauth2/userinfo" ]` dès que `openid`
  est demandé : `elysia-auth` doit tester l'appartenance (ce que fait `jose`), jamais l'égalité stricte.
- Durées par défaut : access token 3 600 s, code 600 s, refresh 30 j. Poser `accessTokenExpiresIn: 900`,
  `codeExpiresIn: 300`, `signedQueryExpiresIn: 600` (spec : 15 min, 5 min).
- 1.7 : `adminCreateOAuthClient` exige une session (`401` sans) ; en 1.6 un appel serveur suffisait. Le
  CLI `seed-ntscout.ts` doit ouvrir une session du bootstrap admin ou passer par l'adapter interne
  (`better-auth-internals.ts`).
- Les redirect URIs `http://127.0.0.1` sont refusées pour un client `web` (message « non-loopback
  hosts ») : le RP de test de 6.4 doit utiliser `https://` (`http://localhost` non testé).
- Un refresh token avec `offline_access` survit à la fin de la session Better Auth (il perd seulement
  `sid`) ; sans `offline_access` il meurt avec la session. Cohérent avec P8 si la suspension révoque
  explicitement les familles.
- `storeTokens` vaut `"hashed"` par défaut, `storeClientSecret` vaut `"hashed"` quand le plugin `jwt` est
  actif : conforme à SEC-21 sans option.

## Verdict D7

**GO** pour Bun 1.5.0 + Elysia 2.0.0-rc.11 + Drizzle 1.0.0-rc.6 + Better Auth **1.7.32**, versions épinglées
exactement. Aucun repli Elysia 1.4 ou Drizzle 0.45 n'est nécessaire.

**NO-GO pour Better Auth 1.6.26** avec cette stack : hors contrat de `peerDependencies` sur Drizzle 1, schéma
généré inutilisable sans correction, pas de `jti` ni `isContinuation`. Si 1.6 devait être imposé, le repli
D7 (Drizzle 0.45 dans `database`) redeviendrait nécessaire.

Réserves du GO (à traiter en S1 à S6, aucune bloquante) : rotation du secret (point 7), liste blanche et
discovery filtrée (point 2), écarts de schéma (point 3).

### Versions à épingler (catalogue)

```json
"better-auth": "1.7.32",
"@better-auth/oauth-provider": "1.7.32",
"@better-auth/drizzle-adapter": "1.7.32",
"@better-auth/core": "1.7.32",
"@better-auth/utils": "0.5.3",
"@better-fetch/fetch": "1.3.3",
"better-call": "1.4.6",
"jose": "6.3.1"
```

À garder du template : `bun 1.5.0`, `elysia 2.0.0-rc.11`, `@elysia/cors 2.0.0-rc.1`,
`drizzle-orm 1.0.0-rc.6`, `drizzle-kit 1.0.0-rc.6`, `postgres 4.3.0`, `typescript 7.1.2`. Pas de paquet
`redis`. Générateur : `bunx auth@1.7.32 generate` (même version que `better-auth`). Tous ces paquets
Better Auth exclus des mises à jour automatiques de Renovate (SEC-13) et montés ensemble.

## Corrections à apporter à la spec

1. **En-tête et 6.2 (S0)** : remplacer « Better Auth (1.6.26 et dernière 1.7) » par la version retenue
   1.7.32 ; 2.2 : ajouter à `apps/api` `@better-auth/drizzle-adapter`, `@better-auth/core`,
   `@better-auth/utils`, `@better-fetch/fetch`, `better-call` (pairs exigés par le linker isolé) ;
   « client Redis » devient `Bun.RedisClient` (aucune dépendance).
2. **3.5, noms de tables** : `oauth_clients`, `oauth_access_tokens`, `oauth_refresh_tokens`,
   `oauth_consents` deviennent `oauth_client`, `oauth_access_token`, `oauth_refresh_token`,
   `oauth_consent` (les noms générés), ou bien la spec impose le pluriel et déclare le renommage via
   l'option `schema` du plugin (`schema.oauthClient.modelName`), ce qui reste à tester. Recommandation :
   garder les noms générés.
3. **3.5, colonnes** : ajouter les colonnes 1.7.32 listées au point 3 (`jwks.alg`, `jwks.crv`, et celles de
   `oauth_client`, `oauth_refresh_token`, `oauth_access_token`, `oauth_consent`), ajouter les tables
   `oauth_resource`, `oauth_client_resource`, `oauth_client_assertion`, retirer `oauth_clients.public` et
   `oauth_clients.type`. Les FK vers `oauth_client.client_id` des tables NTAuth
   (`oauth_token_revocations`, `oauth_authorization_contexts`) restent valables.
4. **3.5, schéma Drizzle** : utiliser `@better-auth/drizzle-adapter/relations-v2`, `defineRelationsPart`
   et `drizzle({ client, relations })` ; déclarer `user.status`, `user.status_changed_at`,
   `user.deleted_at` et `session.mfa_verified_until` en `additionalFields` (`input: false`).
5. **3.5, `oauth_authorization_contexts.request_hash`** : remplacer « requête signée canonique
   (paramètres triés, `sig` inclus) » par « requête canonique triée sans `sig`, `exp`, `ba_iat`, `ba_pl`,
   `ba_param`, `prompt` », calculée de la même façon côté page et côté hook (via `getOAuthProviderState()`).
6. **1.4 P7 étape 5 et 7.1** : préciser que `consentReferenceId` lit l'état de requête via
   `getOAuthProviderState()` (son contexte n'a ni client ni requête), qu'il est appelé à
   `/oauth2/continue` et deux fois à `/oauth2/consent`, jamais au token ni au refresh, et qu'il doit lever
   une `APIError` sans contexte valide. La revérification au refresh se fait dans
   `customAccessTokenClaims`.
7. **7.1 et SEC-21** : remplacer `validAudiences` par `resources: ["urn:neotamia:service:ntscout"]` et le
   lien client-ressource dans le seed ; poser `accessTokenExpiresIn: 900`, `codeExpiresIn: 300`,
   `signedQueryExpiresIn: 600`.
8. **2.7 (`elysia-auth`)** : `aud` peut être un tableau incluant l'endpoint userinfo ; tester
   l'appartenance. Les access tokens portent `typ: at+jwt`, accepter ce `typ`.
9. **1.5 et L4** : la découverte servie par Better Auth annonce `introspection_endpoint` : la filtrer ;
   la route racine `/.well-known/openid-configuration` est à fournir par NTAuth.
10. **SEC-15 / 2.5** : remplacer `BETTER_AUTH_SECRET[_FILE]` par `BETTER_AUTH_SECRETS[_FILE]`
    (`<version>:<secret>,...`) dès la V1, avec la procédure du point 7 (déconnexion générale à chaque
    rotation, retrait d'une version seulement après disparition des clés JWKS chiffrées avec elle) ;
    ajouter un test d'intégration qui démarre avec `2:B,1:A` sur des clés chiffrées en A.
11. **Seed (L4) et RP de test (6.4)** : `adminCreateOAuthClient` exige une session en 1.7 ; redirect URIs
    du RP de test en `https://`, pas `http://127.0.0.1` (`http://localhost` non testé).
12. **P9 et SEC-35** : créer la première clé de signature au bootstrap plutôt qu'à la première requête
    (une course a créé deux clés en 1.6.26 ; non reproduite en 1.7.32, mais gratuite à éviter).
