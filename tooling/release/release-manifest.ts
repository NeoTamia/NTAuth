// Publication manifest (spec 6.3, L5) of the published packages. In the monorepo a package exports its sources and declares
// `catalog:` and `workspace:*` versions; the published manifest points at `dist` and pins every
// dependency to the exact version the monorepo resolves, so npm and GitHub Packages receive the same
// tarball whatever registry or package manager installs it.

export interface SourceManifest {
  name: string;
  version: string;
  description?: string;
  license: string;
  repository?: unknown;
  type?: string;
  sideEffects?: boolean;
  publishConfig?: Record<string, unknown>;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  [key: string]: unknown;
}

export interface VersionSources {
  /** Root `workspaces.catalog`. */
  catalog: Record<string, string>;
  /** Version of every workspace package, by name. */
  workspaces: Record<string, string>;
  /** A real release refuses the unreleased placeholder version `0.0.0` (itself or a workspace dependency). */
  release?: boolean;
}

const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
export const PUBLISHED_FILES = Object.freeze(["dist", "README.md", "LICENSE"]);

function exactVersion(name: string, specifier: string, sources: VersionSources): string {
  let version = specifier;
  if (specifier === "catalog:" || specifier === "catalog:default") version = sources.catalog[name] ?? "";
  else if (specifier.startsWith("workspace:")) version = sources.workspaces[name] ?? "";
  if (!EXACT_VERSION.test(version)) {
    throw new Error(`${name}: "${specifier}" does not resolve to an exact version (got "${version}")`);
  }
  if (sources.release && version === "0.0.0") throw new Error(`${name}: 0.0.0 is not a released version`);
  return version;
}

function pin(dependencies: Record<string, string> | undefined, sources: VersionSources) {
  if (!dependencies) return undefined;
  return Object.fromEntries(
    Object.entries(dependencies).map(([name, specifier]) => [name, exactVersion(name, specifier, sources)])
  );
}

export function createReleaseManifest(source: SourceManifest, sources: VersionSources): Record<string, unknown> {
  if (source.license !== "GPL-3.0-only") throw new Error(`unexpected license ${source.license}`);
  const dependencies = pin(source.dependencies, sources);
  const peerDependencies = pin(source.peerDependencies, sources);
  return {
    name: source.name,
    version: exactVersion(source.name, source.version, sources),
    description: source.description,
    license: source.license,
    repository: source.repository,
    type: "module",
    sideEffects: source.sideEffects ?? false,
    types: "./dist/index.d.ts",
    module: "./dist/index.js",
    main: "./dist/index.js",
    exports: {
      ".": { types: "./dist/index.d.ts", aot: "./dist/index.aot.ts", default: "./dist/index.js" },
      "./package.json": "./package.json",
    },
    files: [...PUBLISHED_FILES],
    // Bun's library layout: consumers compiling with `--aot` type check `index.aot.ts` under these.
    compilerOptions: { strict: true, noUncheckedIndexedAccess: true },
    ...(dependencies ? { dependencies } : {}),
    ...(peerDependencies ? { peerDependencies } : {}),
    // Provenance is a command-line flag of the release (`publish.ts`): npm only, since GitHub Packages
    // has none, and a `publishConfig.provenance` here could not be turned off for the mirror.
    publishConfig: { access: "public" },
  };
}
