# Erreur de types du bundle `.aot.ts` (NTAUTH-133, T9)

État au 2026-12-25 : texte d'issue prêt, **non publié** (décision du propriétaire : ne pas
l'ouvrir pour l'instant). Recherche des doublons sur `oven-sh/bun` le même jour : aucune issue ne
décrit ce défaut ; voisines, sans le couvrir : #51166 (vérification du `.aot.ts` qui ignore
`types` du tsconfig), #51167 et #51397 (pouvoir ne pas émettre de `.aot.ts`). Refaire cette
recherche avant toute publication.

## Diagnostic

`bun run build` dans `apps/api` (`bun build --dts`) affiche :

```text
warn: the .aot.ts files that --aot compiles a package from are left out: they have type errors,
the first at index.aot.ts:134511:7: TS2353: Object literal may only specify known properties, and
'table' does not exist in type '{ isSingleTable?: boolean | undefined; }'.
```

Le code en cause est `drizzle-orm/pg-core/dialect.js` (1.0.0-rc.6), mais **le défaut vient de Bun, pas
de Drizzle** : le JS de Drizzle est valide et son `.d.ts` déclare `buildSelection` en `private`, sans
type. Pour garder les types d'un JS de `node_modules`, Bun 1.5.0 recopie ce JS dans le `.aot.ts` et
précède chaque ligne d'un `// @ts-ignore`, sauf les lignes situées dans une substitution `${...}` d'un
template literal qui s'étend sur plusieurs lignes. Ces lignes sont donc vérifiées comme du
TypeScript. Drizzle appelle justement `this.buildSelection(returning, {\n isSingleTable: true,\n table\n })`
dans le template `` sql` returning ${...}` `` de `buildDeleteQuery`, `buildUpdateQuery` et
`buildInsertQuery`, et TypeScript déduit le type du paramètre `{ isSingleTable = false, table } = {}` de
son initialiseur.

La reproduction ci-dessous n'utilise pas Drizzle : le même appel hors template ne produit aucune
erreur. L'issue est donc à ouvrir chez Bun (`oven-sh/bun`) ; Drizzle n'a rien à corriger.

- Registre npm (2026-12-25) : aucune version de `drizzle-orm` après `1.0.0-rc.6` (dist-tag `rc`), et
  `latest` est `0.45.4`. Aucune montée de version possible, et elle ne corrigerait rien.
- Bun : `latest` est `1.5.0`, la version du dépôt. Les canaris (`1.5.0-canary.20261225.1`) n'ont
  pas été testés.
- Impact NTAuth : aucun. Rien n'est compilé en `--aot`, les `.d.ts` (dont `app.d.ts`) sont complets ;
  seuls les `.aot.ts` sont omis de `dist/`.
- À la prochaine version de Bun, relancer `bun run build` dans `apps/api` : l'avertissement doit
  disparaître ou désigner une autre erreur.

## Texte de l'issue (anglais, pour `oven-sh/bun`)

**Title:** `bun build --dts`: lines inside a multi-line template literal substitution of bundled JS are type checked in `.aot.ts`

**Body:**

### What version of Bun is running?

1.5.0 (Linux x64)

### What steps can reproduce the bug?

A JavaScript dependency (no TypeScript source) bundled by `bun build --dts`:

```sh
mkdir -p repro/node_modules/fake-lib && cd repro
cat > node_modules/fake-lib/package.json <<'JSON'
{ "name": "fake-lib", "version": "1.0.0", "type": "module", "main": "./index.js", "types": "./index.d.ts" }
JSON
cat > node_modules/fake-lib/index.d.ts <<'TS'
export declare class Dialect {
  buildDelete(table: unknown): unknown;
}
TS
cat > node_modules/fake-lib/index.js <<'JS'
const tag = (strings, ...values) => ({ strings, values });

export class Dialect {
	buildSelection(fields, { isSingleTable = false, table } = {}) {
		return [fields, isSingleTable, table];
	}
	buildDelete(table) {
		return tag` returning ${this.buildSelection([], {
			isSingleTable: true,
			table
		})}`;
	}
}
JS
printf 'import { Dialect } from "fake-lib";\n\nexport const dialect = new Dialect();\n' > index.ts
echo '{ "compilerOptions": { "strict": true, "module": "preserve", "moduleResolution": "bundler", "target": "esnext", "skipLibCheck": true } }' > tsconfig.json
bun build index.ts --outdir dist --target bun --dts
```

The same happens with a real package, e.g. `drizzle-orm@1.0.0-rc.6`
(`import { PgDialect } from "drizzle-orm/pg-core"; export const dialect = new PgDialect();`), whose
`pg-core/dialect.js` uses this pattern in `buildDeleteQuery`, `buildUpdateQuery` and
`buildInsertQuery`.

### What is the expected behavior?

`dist/index.aot.ts` is written, like it is when the call is not inside a template literal: every line
copied from a JavaScript file is preceded by `// @ts-ignore`, so JavaScript that is valid at runtime
never fails the type check.

### What do you see instead?

```text
warn: the .aot.ts files that --aot compiles a package from are left out: they have type errors, the first at index.aot.ts:20:7: TS2353: Object literal may only specify known properties, and 'table' does not exist in type '{ isSingleTable?: boolean | undefined; }'.
```

and no `.aot.ts` is written. The lines of the object literal inside `${...}` get no `// @ts-ignore`
(they are part of the template literal token), so TypeScript checks them against the type it infers
from the `= {}` initializer. Replacing `` tag` returning ${this.buildSelection(...)}` `` with a plain
`return this.buildSelection([], { ... })` over the same lines produces a valid `.aot.ts`.

### Additional information

Suggested fix: emit `// @ts-ignore` for lines inside template literal substitutions too, or wrap
bundled JavaScript modules in a construct that disables checking for the whole module (for example a
`// @ts-nocheck` region per module, if the `.aot.ts` layout allows it).
