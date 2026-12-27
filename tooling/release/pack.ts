// `bun run release:pack [--dry-run] [--release-dir <dir>]`, from a published package's directory
// (`@neotamia/permissions`, `@neotamia/elysia-auth`): builds `dist`, stages the publishable package in
// `<release-dir>/package` (dist, README, LICENSE and the release manifest, nothing else) and packs it
// into `<release-dir>/<scope>-<name>-<version>.tgz` (default `.release`). `bun pm pack` writes fixed
// dates and modes, so the same commit always yields the same bytes. The release workflow publishes
// that one tarball to npm and GitHub Packages and compares its hash (NTAUTH-101, `publish.ts`).
// Without `--dry-run`, unreleased `0.0.0` versions are refused.
import { cp, mkdir, readdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createReleaseManifest, PUBLISHED_FILES, type SourceManifest } from "./release-manifest";

const packageDir = process.cwd();
const rootDir = resolve(import.meta.dir, "../..");
const dryRun = process.argv.includes("--dry-run");
const releaseDirArgument = process.argv.indexOf("--release-dir");
const releaseDir = resolve(
  releaseDirArgument === -1 ? join(packageDir, ".release") : (process.argv[releaseDirArgument + 1] ?? "")
);
const stageDir = join(releaseDir, "package");

async function run(command: string[], cwd: string): Promise<string> {
  const child = Bun.spawn(command, { cwd, stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  if (code !== 0) throw new Error(`${command.join(" ")} failed (${code}):\n${stdout}${stderr}`);
  return `${stdout}${stderr}`;
}

async function workspaceVersions(): Promise<Record<string, string>> {
  const groups = await Promise.all(
    ["apps", "packages"].map(async group =>
      (await readdir(join(rootDir, group), { withFileTypes: true }))
        .filter(entry => entry.isDirectory())
        .map(entry => join(rootDir, group, entry.name, "package.json"))
    )
  );
  const manifests = await Promise.all(
    groups.flat().map(async path => {
      const file = Bun.file(path);
      return (await file.exists()) ? ((await file.json()) as { name?: string; version?: string }) : {};
    })
  );
  return Object.fromEntries(
    manifests.flatMap(manifest => (manifest.name && manifest.version ? [[manifest.name, manifest.version]] : []))
  );
}

const source = (await Bun.file(join(packageDir, "package.json")).json()) as SourceManifest;
const root = (await Bun.file(join(rootDir, "package.json")).json()) as {
  workspaces: { catalog: Record<string, string> };
};
const manifest = createReleaseManifest(source, {
  catalog: root.workspaces.catalog,
  workspaces: await workspaceVersions(),
  release: !dryRun,
});

await rm(join(packageDir, "dist"), { recursive: true, force: true });
await run(["bun", "run", "build"], packageDir);
await rm(releaseDir, { recursive: true, force: true });
await mkdir(stageDir, { recursive: true });
await Promise.all(PUBLISHED_FILES.map(file => cp(join(packageDir, file), join(stageDir, file), { recursive: true })));
await Bun.write(join(stageDir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);

const output = await run(
  ["bun", "pm", "pack", "--ignore-scripts", "--destination", releaseDir, ...(dryRun ? ["--dry-run"] : [])],
  stageDir
);
process.stdout.write(output);
