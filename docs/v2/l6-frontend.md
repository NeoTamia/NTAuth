# Lot L6 : frontend

Ce document décrit le frontend de NTAuth v2 livré par le lot L6 (`apps/web`) : direction visuelle,
architecture, écrans, tests, décisions prises faute de précision dans la spécification et demandes
aux autres lots. La spécification `ntauth-v2-spec.md` (section 5) reste la référence ; le frontend
v1 n'a été repris ni pour le code ni pour le design.

## 1. Direction visuelle

Un fournisseur d'identité doit inspirer confiance : l'interface est sobre, nette et lisible, sans
dégradé, halo ni emoji. Mode « Operate » : des composants familiers, une seule famille de police
(pile système), une échelle typographique serrée et des états d'erreur explicites.

- **Jetons** (`app/assets/css/main.css`) : chaque couleur est une paire `light-dark()` en OKLCH,
  exposée à Tailwind par `@theme inline` (`bg-canvas`, `bg-surface`, `text-ink`, `text-ink-muted`,
  `border-line`, `bg-accent`, `text-danger-ink`...). Encre sur papier, un seul accent vert sapin
  réservé aux actions principales, à la sélection et au focus. Contrastes visés WCAG 2.2 AA.
- **Clair, sombre, système** : le thème suit le système ; le sélecteur (pied des pages publiques,
  barre latérale) écrit le cookie `ntauth-theme`, et le serveur pose `html[data-theme]` pour éviter
  tout flash.
- **Composants** (`app/components/ui`) : `Button` (variantes, état de chargement qui bloque le double
  envoi), `Input`, `Select` natif, `Textarea`, `Checkbox`, `Field` (libellé, aide, erreur reliés par
  `aria-describedby`), `Alert`, `Badge`, `Skeleton`, `Dialog` et `ConfirmDialog` (reka-ui : piège du
  focus, Échap, saisie de l'email pour une suppression), `Menu`, `Tabs`, `Tooltip`, `CopyButton`.
  Composants d'application dans `app/components/app` (coquille, navigation, `ErrorState` avec
  référence copiable et « Réessayer », `EmptyState`, `RelativeTime`, `OtpInput`, `QrCode`...).
- **Mise en page** : pages OAuth en colonne centrée, carte sur grand écran et pleine largeur sur
  mobile ; pages authentifiées avec barre supérieure, navigation latérale (feuille sur mobile) et
  badge « Mode administrateur : 9 min » pendant l'élévation.
- **Mouvement** : 150 à 250 ms, courbe ease-out, uniquement pour signaler un changement d'état ;
  `prefers-reduced-motion` le neutralise.

## 2. Architecture

- **Client d'API.** Toutes les requêtes `/api/v1` passent par le client Eden de
  `packages/api-client`. Tant que les routes des lots L1 à L4 ne sont pas fusionnées, le type `App`
  de l'API n'a que des plugins vides : `app/lib/api/contract.ts` décrit la forme qu'Eden inférera,
  typée par `@neotamia/ntauth-contracts`, et `useApi()` expose `v1`, une vue de ce même client. À
  l'intégration, on retire le transtypage dans `useApi()` : les vrais types Eden prennent le relais
  et toute divergence devient une erreur de compilation dans les pages. Quelques schémas n'exportent
  pas de type statique et `apps/web` ne peut pas importer `typebox` (pas une de ses dépendances) :
  ces types sont recopiés à la main dans `contract.ts`, avec le nom du schéma suivi.
- **Erreurs globales.** `useApi().call()` transforme chaque problème RFC 9457 en `ApiError` (`code`,
  `requestId`, `issues`, `retryAfterSeconds`) : `401` vers `/sign-in?redirect=`, `428` vers
  `/account/security/mfa?redirect=`, `403 MFA_CHALLENGE_REQUIRED` ouvre `StepUpDialog` puis rejoue une
  seule fois, une requête sans réponse donne `NETWORK_ERROR`. `useFormErrors` place les `issues` au
  champ et donne le focus au premier champ fautif ; `useCountdown` affiche l'attente d'un `429`.
  Les textes viennent de `app/lib/messages.ts` (codes) et `app/lib/labels.ts` (énumérations, scopes,
  erreurs OAuth) ; aucun message serveur n'est affiché tel quel.
- **Better Auth.** `useAuthSession()` regroupe les appels `/api/auth/*` (session, connexion,
  sessions, `oauth2/consent`), dont le format d'erreur `{ code }` est conservé dans
  `ApiError.providerCode` pour l'aiguillage seulement.
- **Requête OAuth signée.** `useRawQuery()` capture la query brute pendant le rendu serveur et la
  transmet dans le payload : à l'hydratation, Vue Router réécrit la barre d'adresse avec son propre
  encodage, `window.location.search` n'est donc plus les octets signés. Les sauts vers l'étape
  suivante ou vers le client passent par `leaveTo()` (`window.location.assign`), car `navigateTo`
  normalise l'encodage de la query.
- **Pages à jeton en fragment** (`/reset-password`, `/invitations/accept`) : `useFragmentToken()` lit
  le jeton puis le retire de l'URL (`history.replaceState`) avant tout appel.
- **Navigation** construite depuis `GET /api/v1/me` ; chaque page gère malgré tout `403` et `404`.
- **Listes** : `useCursorList` garde filtres et curseur dans l'URL et ajoute « Charger plus ».

## 3. Écrans livrés

- **5.2 OAuth et connexion** : `/sign-in` (bandeau du client, requête signée transmise inchangée,
  message unique non énumérant, compte à rebours sur `429`, requête expirée ou invalide sans
  formulaire, retour d'invitation acceptée), `/forgot-password`, `/reset-password`,
  `/invitations/accept` (nouveau compte, compte existant, autre compte connecté, double clic sans
  double création), `/select-organization` (présélection, sélection automatique d'une organisation
  unique, état vide qui renvoie `access_denied`, rechargement sur `ORGANIZATION_CONTEXT_INVALID`),
  `/consent` (client, organisation rappelée, scopes en français, Autoriser et Refuser, changer
  d'organisation), `/signed-out`, `/error` (code OAuth, référence, aucun lien vers le client).
- **5.3 Compte** : `/account` (nom modifiable, email en lecture seule, organisations, accès
  rapides), `/account/security` (changement de mot de passe, sessions et révocations, résumé MFA),
  `/account/security/mfa` (mot de passe, QR code et clé copiable, code, disparition du secret à la
  confirmation ou après 10 min, remplacement d'appareil sous élévation), modale de step-up globale,
  `/account/applications` (NTAUTH-138, « Applications connectées » : une entrée par application et
  organisation avec permissions, date du consentement et dernière utilisation ; révocation après
  une confirmation qui en liste les conséquences ; état vide ; un `404` sur la révocation, déjà
  faite dans un autre onglet, rafraîchit simplement la liste).
- **5.4 Organisations** : `/orgs` (création par un platform admin), `/orgs/:orgId` (vue
  d'ensemble), `/orgs/:orgId/members` et la fiche membre (rôles limités selon l'acteur, suspension,
  réactivation, retrait avec conséquences listées, grants, groupes, policies directes et
  effectives), `/orgs/:orgId/invitations` (inviter, relancer, annuler, historique),
  `/orgs/:orgId/groups` et le détail d'un groupe (suppression bloquée tant que des policies y sont
  attachées), `/orgs/:orgId/access` (donner, désactiver, révoquer), `/orgs/:orgId/policies` et
  l'éditeur (modes visuel et JSON sans perte, validation locale puis serveur, versions, diff,
  rollback, conflit de version, attachments), `/orgs/:orgId/audit`. Bandeau et actions désactivées
  pour une organisation suspendue (sauf platform admin).
- **5.5 Administration** : `/admin` (raccourcis et alertes), `/admin/users` et la fiche
  utilisateur (cycle de vie, suppression avec saisie de l'email, sessions, rôle plateforme, reset
  MFA jamais sur soi), `/admin/organizations`, `/admin/services`, `/services/:serviceKey`
  (catalogue avec format validé en ligne), `/admin/oauth-clients` et la fiche client (secret
  affiché une seule fois, rotation, désactivation), `/admin/signing-keys` (rotation d'urgence),
  `/admin/audit`.
- **5.6 Audit** : composant partagé `AuditExplorer` (filtres dans l'URL, pagination par curseur,
  détail avec `requestId` copiable, export NDJSON avec avertissement de troncature, périmètre vide).

## 4. Tests

- **Composants** (Vitest, `apps/web/tests/unit`, `bun run test:unit`) : client d'API et erreurs
  globales (401, 428, step-up rejoué une fois, annulation, erreur réseau, `issues`), modale de
  step-up (6 chiffres, collage, code faux, verrou), formulaires de mot de passe et d'invitation,
  états de `/sign-in`. Ils passent par l'adaptateur en mémoire `tests/support/fake-api.ts` au moyen
  d'un `fetch` remplacé (`tests/unit/helpers.ts`).
- **Navigateur** (Playwright, desktop et mobile, `apps/web/tests/e2e`) : sur la vraie API, avec le
  worker, Mailpit, le RP NTScout de test et le resource server de L5 (configuration racine, build
  de production, ou `playwright.nook.config.ts` sur la stack Nook, voir `integration.md`) : P2, P3
  et P4 avec les vrais emails, P5, P7 complet (deux organisations, sélection automatique, aucune
  organisation, refus, consentement déjà donné, requête expirée ou altérée, erreur non
  redirigeable, parcours clavier), P10, compte et MFA, administration plateforme (utilisateurs,
  clients OAuth, clés de signature), pages membre et groupe, navigation mobile, en-têtes SEC-30,
  absence de violation CSP et audit `@axe-core/playwright` sans violation sérieuse ou critique.
  Les données viennent de `apps/api/tests/support/e2e-seed.ts`, un jeu par projet Playwright ; un
  passage les consomme, il faut relancer le seed avant le suivant. La suite sur l'adaptateur en
  mémoire (`apps/web/tests/browser`) a été retirée après ce portage (NTAUTH-135).

- Le typecheck de `apps/web` vérifie aussi `tests/` (`bun check -p tests --runExternalCode`).

## 5. Décisions et écarts (option la plus sûre)

1. **Aucune organisation éligible** : « Revenir à l'application » appelle `oauth2/consent` avec
   `accept: false` ; Better Auth renvoie l'URI de redirection enregistrée du client avec
   `error=access_denied`. La page ne construit jamais elle-même d'URL vers le client.
2. **Requête expirée ou invalide** : sur `authorization-context` et `organization-selection`, tout
   `400` autre que `ORGANIZATION_CONTEXT_INVALID` est traité comme une requête expirée ou altérée.
   Sur `/sign-in`, un `400` dont le code Better Auth évoque la signature ou l'expiration aussi.
3. **`exp` lu côté navigateur** uniquement comme indice d'ergonomie, pour ne pas afficher un
   formulaire voué à l'échec ; le serveur reste seul juge (SEC-13).
4. **Icônes de client** d'une autre origine non chargées (CSP `img-src 'self'`, aucune requête
   tierce sur ces pages) : initiale du client à la place.
5. **Invitation pour un compte existant** : le jeton attend dans le `sessionStorage` de l'onglet
   pendant la connexion, puis il est effacé à l'acceptation ou au rejet.
6. **QR code** rendu par un encodeur local (`app/lib/qr.ts`, mode octet, niveau M, versions 1 à 40),
   vérifié bit pour bit contre `uqr` : aucune bibliothèque ni service tiers ne voit le secret, et
   aucune dépendance n'est ajoutée.
7. **Types recopiés** pour les schémas sans type statique exporté (voir 2).
8. **Tests navigateur sur un adaptateur en mémoire** : la spécification exclut un serveur mock pour
   les tests composants ; faute de routes des lots L1 à L4, les tests navigateur servent le même
   adaptateur. À l'intégration (6.4), ils passent sur la vraie API.
9. **Dates d'Eden dans les documents de policy** : le client Eden de `packages/api-client`
   convertit en `Date` toute chaîne qui ressemble à une date, y compris `"version": "2026-01-01"`
   d'un document de policy, ce qui corromprait les policies à l'enregistrement.
   `app/lib/api/repair.ts` (appliqué par `useApi().call`) rend leur forme texte aux valeurs situées
   sous un tableau `statements` et restaure `version`. Une valeur de condition au format
   `AAAA-MM-JJ` revient à l'identique ; un autre format de date revient en ISO.
10. **Pas de rendu serveur dépendant d'un `watch`** : les listes (`useCursorList`) et les états
    dérivés sont calculés avant le rendu serveur, sinon l'hydratation recyclait le DOM du squelette.
    Un `403 MFA_CHALLENGE_REQUIRED` reçu au rendu serveur ouvre la fenêtre de code au montage
    (`AppErrorState`), et les requêtes concurrentes partagent une seule fenêtre et sont toutes
    rejouées une fois.
11. **Consentement** : le texte de `/consent` indique que l'accord est mémorisé pour le client et
    l'organisation (D9) et qu'il se retire depuis « Applications connectées » (NTAUTH-138), sans
    lien : la page ne quitte pas le flux OAuth.

## 6. Demandes aux autres lots (changements additifs)

- **L1** : date d'enrôlement MFA dans `MfaStatusSchema` et `MeSchema`. Fait (NTAUTH-132) :
  `enrolledAt`, affichée par `/account/security` et `/account/security/mfa`.
- **L2** : nom de l'en-tête de troncature de l'export d'audit (le frontend lit
  `x-ntauth-export-truncated`) ; lecture des jobs email en échec pour les alertes de `/admin`. Fait
  (NTAUTH-132) : `GET /api/v1/email-jobs`, affiché dans les alertes de `/admin` (cinq jobs au plus).
- **L3** : origine de chaque policy effective (directe, rôle, groupe) dans `EffectivePoliciesSchema` ;
  `GET /api/v1/groups/:groupId` et `GET /api/v1/services/:serviceKey`. Fait (NTAUTH-132) : la page
  d'un groupe et le catalogue d'un service les lisent au lieu de chercher dans les listes.
- **L4** : code du `400` renvoyé pour une requête signée invalide ou expirée sur
  `authorization-context` ; forme de la réponse de création d'un client OAuth (le frontend attend
  `clientSecret` à côté du client pour un client confidentiel) ; date de la prochaine rotation des
  clés de signature (aujourd'hui calculée : création de la clé active plus 90 jours) ;
  `errorPage` de Better Auth pointant sur `/error` avec `request_id` si possible.
- **Intégrateur (`packages/api-client`)** : traité sur `rewrite/v2` par d47a238 (seuls les champs
  `...At` sont convertis en `Date`). Après la fusion, `app/lib/api/repair.ts` ne change plus rien
  et peut être retiré avec son test.
- **L2** : `UserDetail.memberships` ne donne ni l'identifiant ni le nom de l'organisation (la fiche
  utilisateur de `/admin/users/:userId` ne peut afficher que rôle, statut et date).
- **Intégration** : fait pour les tests navigateur (NTAUTH-135) ; reste à retirer le transtypage de
  `useApi()`.

## 7. Reste à faire

- Retirer `ContractApi` de `useApi()` quand `App` expose les routes des lots, et corriger les écarts
  de types révélés.
- Afficher l'origine des policies effectives dès que le contrat la porte (la date d'enrôlement MFA
  est affichée depuis NTAUTH-132).
