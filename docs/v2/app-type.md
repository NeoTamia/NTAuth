# Type `App` : garder ses déclarations petites

Le web et `packages/api-client` typent leurs appels avec le type `App` de l'API, lu dans
`apps/api/dist/app.d.ts` (écrit par `bun run build`). Le compilateur refuse de sérialiser un type
d'environ 1 Mo (TS7056) : au-delà, le build de l'API échoue. Ce document donne les mesures de
NTAUTH-139 et la règle à suivre pour ajouter une route, un hook ou un code d'erreur.

## Pourquoi le type grossit

Elysia écrit le type de réponse de chaque route en entier, statut par statut. Un type nommé n'y
change rien : `ExtractErrorFromHandle` passe chaque corps par `Prettify`, et Elysia déplie aussi ses
propres types exprès (pour `fromTypes`). L'interface `ProblemDocument` de `http/problem.ts` était
donc recopiée en entier.

Ce qu'un hook renvoie s'ajoute à **chaque statut de chaque route** déclarée après lui. Le hook
`onError` global renvoyait un problème pour les 11 statuts du catalogue : 11 entrées sur chacune des
78 routes.

## Mesures (`apps/api/dist/app.d.ts`)

| État                                       | Taille    | Détail                                                                                                                                                         |
| ------------------------------------------ | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Avant NTAUTH-139                           | 866 149 o | entrées d'erreur : 768 Ko (88 %), dont 715 Ko venus du hook `onError` (793 entrées) et 52 Ko du 422 d'Elysia ; schémas de succès, entrées et structure : 98 Ko |
| Avant, avec un code de plus (413)          | ~917 Ko   | mesure du ticket : chaque code et chaque route recopient l'union                                                                                               |
| Hook `onError` typé `unknown`              | 289 781 o | schémas d'erreur déclarés par les routes : 156 Ko (199 entrées, environ 0,8 Ko chacune) ; 422 d'Elysia : 28 Ko (38 routes) ; `/ready` : 0,5 Ko                 |
| Plus `PAYLOAD_TOO_LARGE` dans le catalogue | 289 781 o | un nouveau code ne coûte plus rien                                                                                                                             |

Pistes évaluées :

- **Type d'erreur commun nommé** : sans effet, la mesure de 866 Ko l'avait déjà (`ProblemDocument`),
  Elysia le déplie.
- **Erreurs typées plus largement** (`ProblemDocument<string>`) : déjà en place à 866 Ko. Le corps est
  large, mais les 11 statuts restent recopiés par route.
- **Un treaty Eden par domaine** : chaque déclaration serait plus petite, mais le total resterait
  vers 866 Ko et chaque route garderait ses 11 copies. Le client deviendrait aussi plus lourd à
  utiliser (un client par plugin). Écartée.
- **Hook d'erreur hors du type** (retenue) : `onError` est typé `Promise<unknown>`. Elysia ignore un
  hook qui renvoie `unknown` (`RouteHookReturn`), le comportement à l'exécution ne change pas. Le
  coût d'un code devient nul, celui d'une route se limite à ses propres schémas.

## Ce que voit le client

- `data` reste typé précisément par route (schémas de succès des contrats).
- `error` ne liste que les échecs qu'une route documente elle-même : refus MFA (`403`, `428`, `429`),
  problèmes des routes IAM, et le `422` qu'Elysia ajoute aux routes qui valident une entrée. Une route
  sans échec documenté a pour erreur `{ status: unknown; value: unknown }` (Eden).
- N'importe quel appel peut quand même répondre n'importe quel problème du catalogue : le client lit
  donc toujours le statut sur `response.status` et décode le corps avec `toApiError`
  (`apps/web/app/lib/api-error.ts`), qui vérifie `code` avec `isProblemCode`. C'est ce que fait déjà
  `useApi().call`, et `ApiResult` (`apps/web/app/lib/api/contract.ts`) type l'erreur en `unknown`.
- Le `422` d'Elysia décrit son propre corps de validation, alors que l'API répond
  `VALIDATION_ERROR` au format RFC 9457 : ne pas s'y fier, passer par `toApiError`.

## Règle pour une route, un hook ou un code

1. **Un hook global ou de plugin** (`onError`, `onBeforeHandle`, `onAfterHandle`) qui renvoie un
   problème est typé `Promise<unknown>` (ou `unknown`), comme `onError` dans `app.ts`. Sinon il
   recopie ses statuts dans chaque route qu'il couvre. `onRequest` n'ajoute rien (Elysia ne type pas
   son retour) : les refus CSRF, de taille et de débit peuvent y renvoyer `problemOf`.
2. **Une route** lève `DomainError` plutôt que de renvoyer `problemOf` : une erreur levée ne passe pas
   dans le type. Renvoyer `problemOf` n'est justifié que si la route doit d'abord valider une
   transaction (refus MFA de L1).
3. **Les schémas d'erreur déclarés** (`response: { 403: ApiProblemSchema }`) coûtent environ 0,8 Ko
   par statut et par route. N'en déclarer que pour les statuts sur lesquels le client branche un
   comportement ; la documentation OpenAPI des autres erreurs ne justifie pas leur poids. Les routes
   IAM en déclarent sept (`problems` de `routes/iam/support.ts`) : c'est l'essentiel des 156 Ko.
4. **Un code d'erreur** s'ajoute dans `packages/contracts/src/problems.ts` (intégrateur) et dans la
   table de traduction `apps/web/app/lib/messages.ts`. Il ne change pas la taille du type.
5. **Vérifier** : `bun run build` puis `bun run types:size`, ou `bun run check` qui l'enchaîne (job
   qualité de la CI). La garde `tooling/check-app-type-size.ts` échoue au-delà de 400 Kio (409 600 o). Une hausse
   de plus de quelques Ko pour une route se signale dans la PR, avec la mesure avant et après.
