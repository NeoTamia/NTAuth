// Publishes the released packages to npm and to the GitHub Packages mirror (spec 1.2 and 8.3,
// NTAUTH-101, NTAUTH-131). Run by `.github/workflows/npm-release.yaml`:
//
//   bun tooling/release/publish.ts            the packages whose Release Please tag points at HEAD
//   bun tooling/release/publish.ts --dry-run  every package, contents checked, nothing published
//
// Order is fixed: `@neotamia/permissions` before `@neotamia/elysia-auth`, which pins it. One tarball
// per package is packed once (`release:pack`, reproducible bytes) and sent to both registries; a
// version already present must have the same integrity, so a rerun (the second tag of a release, or
// a retry after a partial failure) skips what is done and refuses anything that differs.
//
// Credentials: npm uses trusted publishing (GitHub OIDC, no token) unless NPM_TOKEN is set; GitHub
// Packages uses GITHUB_TOKEN (`packages: write`). Neither is ever printed.
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

interface ReleasePackage {
  name: string;
  directory: string;
  tagPrefix: string;
}

/** Publication order: dependencies first. */
export const RELEASE_PACKAGES: readonly ReleasePackage[] = Object.freeze([
  { name: "@neotamia/permissions", directory: "packages/permissions", tagPrefix: "permissions-v" },
  { name: "@neotamia/elysia-auth", directory: "packages/elysia-auth", tagPrefix: "elysia-auth-v" },
]);

const REGISTRIES = Object.freeze({
  npm: "https://registry.npmjs.org/",
  github: "https://npm.pkg.github.com/",
});
type Registry = keyof typeof REGISTRIES;

/** npm 11.5.1 is the first CLI with trusted publishing (OIDC). */
const MINIMUM_NPM = [11, 5, 1] as const;

/** Packages released by the tags at HEAD, in publication order; a tag must match its package.json. */
export function selectReleases(tags: readonly string[], versions: Readonly<Record<string, string>>): ReleasePackage[] {
  return RELEASE_PACKAGES.filter(release => {
    const tag = tags.find(candidate => candidate.startsWith(release.tagPrefix));
    if (tag === undefined) return false;
    const version = tag.slice(release.tagPrefix.length);
    if (versions[release.name] !== version) {
      throw new Error(`${tag} does not match ${release.name}@${versions[release.name] ?? "<missing>"}`);
    }
    return true;
  });
}

/** `sha512-<base64>`, the `dist.integrity` the registries report for a tarball. */
export function integrityOf(bytes: ArrayBuffer | Uint8Array): string {
  return `sha512-${new Bun.CryptoHasher("sha512").update(bytes).digest("base64")}`;
}

export function atLeast(version: string, minimum: readonly number[]): boolean {
  const parts = version.split(".").map(part => Number.parseInt(part, 10));
  for (const [index, wanted] of minimum.entries()) {
    const actual = parts[index] ?? 0;
    if (actual !== wanted) return actual > wanted;
  }
  return true;
}

const root = resolve(import.meta.dir, "../..");

async function run(command: string[], options: { cwd?: string; env?: Record<string, string> } = {}) {
  const child = Bun.spawn(command, {
    cwd: options.cwd ?? root,
    env: { ...process.env, ...options.env },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, stdout: stdout.trim(), stderr: stderr.trim() };
}

async function must(command: string[], options: { cwd?: string; env?: Record<string, string> } = {}) {
  const result = await run(command, options);
  if (result.code !== 0) {
    throw new Error(`${command.slice(0, 3).join(" ")} failed (${result.code}):\n${result.stdout}\n${result.stderr}`);
  }
  return result.stdout;
}

async function versionOf(directory: string): Promise<string> {
  return ((await Bun.file(join(root, directory, "package.json")).json()) as { version: string }).version;
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const npmVersion = await must(["npm", "--version"]);
  if (!dryRun && !atLeast(npmVersion, MINIMUM_NPM)) {
    throw new Error(`npm ${npmVersion} is too old for trusted publishing (needs ${MINIMUM_NPM.join(".")})`);
  }

  const versions = Object.fromEntries(
    await Promise.all(RELEASE_PACKAGES.map(async release => [release.name, await versionOf(release.directory)]))
  ) as Record<string, string>;
  const releases = dryRun
    ? [...RELEASE_PACKAGES]
    : selectReleases((await must(["git", "tag", "--points-at", "HEAD"])).split("\n").filter(Boolean), versions);
  if (releases.length === 0) throw new Error("no package release tag points at HEAD");

  if (dryRun) {
    for (const release of releases) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- packs one package at a time, in order.
      await must(["bun", "run", "release:pack", "--dry-run"], { cwd: join(root, release.directory) });
      console.info(`${release.name}@${versions[release.name]}: tarball contents verified, not published`);
    }
    return;
  }

  // A private npm configuration: tokens are read from the environment by npm itself, never written
  // in clear and never passed on a command line.
  const configDirectory = await mkdtemp(join(tmpdir(), "ntauth-release-"));
  const userconfig = join(configDirectory, "npmrc");
  await writeFile(
    userconfig,
    [
      ...(process.env.NPM_TOKEN ? ["//registry.npmjs.org/:_authToken=${NPM_TOKEN}"] : []),
      "//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}",
      "",
    ].join("\n"),
    { mode: 0o600 }
  );
  const npmEnv = { NPM_CONFIG_USERCONFIG: userconfig };
  if (!process.env.GITHUB_TOKEN) throw new Error("GITHUB_TOKEN is required for the GitHub Packages mirror");

  async function publishedIntegrity(spec: string, registry: Registry): Promise<string | undefined> {
    const result = await run(["npm", "view", spec, "dist.integrity", "--registry", REGISTRIES[registry]], {
      env: npmEnv,
    });
    if (result.code === 0) return result.stdout || undefined;
    if (/E404|404 Not Found|is not in this registry/i.test(result.stderr)) return undefined;
    throw new Error(`npm view ${spec} on ${registry} failed:\n${result.stderr}`);
  }

  async function waitForIntegrity(spec: string, registry: Registry, expected: string) {
    for (let attempt = 0; attempt < 12; attempt += 1) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- polls the registry until it serves the version.
      const actual = await publishedIntegrity(spec, registry);
      if (actual === expected) return;
      if (actual !== undefined) throw new Error(`${spec} on ${registry} has integrity ${actual}, expected ${expected}`);
      // oxlint-disable-next-line eslint/no-await-in-loop
      await Bun.sleep(5_000);
    }
    throw new Error(`${spec} is still not visible on ${registry}`);
  }

  try {
    for (const release of releases) {
      const directory = join(root, release.directory);
      const spec = `${release.name}@${versions[release.name]}`;
      // oxlint-disable-next-line eslint/no-await-in-loop -- publication order matters.
      await must(["bun", "run", "release:pack"], { cwd: directory });
      // oxlint-disable-next-line eslint/no-await-in-loop
      const tarballs = (await readdir(join(directory, ".release"))).filter(file => file.endsWith(".tgz"));
      if (tarballs.length !== 1) throw new Error(`${release.name}: expected one tarball, found ${tarballs.length}`);
      const tarball = join(directory, ".release", tarballs[0] ?? "");
      // oxlint-disable-next-line eslint/no-await-in-loop
      const integrity = integrityOf(await Bun.file(tarball).arrayBuffer());
      console.info(`${spec}: packed ${tarballs[0]} (${integrity})`);

      // A package must never reference a version of another NeoTamia package that npm does not have.
      // oxlint-disable-next-line eslint/no-await-in-loop
      const staged = (await Bun.file(join(directory, ".release", "package", "package.json")).json()) as {
        dependencies?: Record<string, string>;
      };
      for (const [dependency, version] of Object.entries(staged.dependencies ?? {})) {
        // oxlint-disable-next-line eslint/no-await-in-loop
        if (dependency.startsWith("@neotamia/") && !(await publishedIntegrity(`${dependency}@${version}`, "npm"))) {
          throw new Error(`${spec} depends on ${dependency}@${version}, which is not on npm: publish it first`);
        }
      }

      for (const registry of ["npm", "github"] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop
        const existing = await publishedIntegrity(spec, registry);
        if (existing === integrity) {
          console.info(`${spec}: already on ${registry} with the same tarball, skipped`);
          continue;
        }
        if (existing !== undefined) {
          throw new Error(`${spec} is already on ${registry} with another tarball (${existing}): refusing`);
        }
        const flags =
          registry === "npm"
            ? ["--access", "public", "--provenance"]
            : // GitHub Packages has no provenance; the npm copy carries it for both.
              ["--access", "public", "--no-provenance"];
        // oxlint-disable-next-line eslint/no-await-in-loop
        await must(["npm", "publish", tarball, "--registry", REGISTRIES[registry], ...flags], { env: npmEnv });
        // oxlint-disable-next-line eslint/no-await-in-loop
        await waitForIntegrity(spec, registry, integrity);
        console.info(`${spec}: published to ${registry}`);
      }
    }
  } finally {
    await rm(configDirectory, { recursive: true, force: true });
  }
}

if (import.meta.main) await main();
