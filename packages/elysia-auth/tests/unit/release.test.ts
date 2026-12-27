import { describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createReleaseManifest, type SourceManifest } from "../../../../tooling/release/release-manifest";

const packageDir = resolve(import.meta.dir, "../..");
const sources = { catalog: { jose: "6.3.1", elysia: "2.0.0-rc.11" }, workspaces: { "@neotamia/permissions": "1.2.3" } };
const source: SourceManifest = {
  name: "@neotamia/elysia-auth",
  version: "1.0.0",
  license: "GPL-3.0-only",
  exports: { ".": "./src/index.ts" },
  publishConfig: { access: "public", provenance: true },
  scripts: { build: "bun build" },
  dependencies: { "@neotamia/permissions": "workspace:*", jose: "catalog:" },
  peerDependencies: { elysia: "catalog:" },
  devDependencies: { typescript: "catalog:" },
};

describe("published manifest", () => {
  test("pins catalog and workspace versions, points at dist and drops development fields", () => {
    const manifest = createReleaseManifest(source, sources);
    expect(manifest.dependencies).toEqual({ "@neotamia/permissions": "1.2.3", jose: "6.3.1" });
    expect(manifest.peerDependencies).toEqual({ elysia: "2.0.0-rc.11" });
    expect(manifest.exports).toEqual({
      ".": { types: "./dist/index.d.ts", aot: "./dist/index.aot.ts", default: "./dist/index.js" },
      "./package.json": "./package.json",
    });
    expect(manifest.files).toEqual(["dist", "README.md", "LICENSE"]);
    expect(manifest.license).toBe("GPL-3.0-only");
    expect(manifest.publishConfig).toEqual({ access: "public" });
    expect(manifest).not.toHaveProperty("scripts");
    expect(manifest).not.toHaveProperty("devDependencies");
    expect(JSON.stringify(manifest)).not.toMatch(/catalog:|workspace:|src\//);
  });

  test("refuses ranges, unresolved specifiers and, for a release, the 0.0.0 placeholder", () => {
    expect(() => createReleaseManifest({ ...source, dependencies: { jose: "^6.3.1" } }, sources)).toThrow();
    expect(() => createReleaseManifest({ ...source, dependencies: { other: "catalog:" } }, sources)).toThrow();
    expect(() => createReleaseManifest({ ...source, license: "MIT" }, sources)).toThrow();
    const unreleased = { ...sources, workspaces: { "@neotamia/permissions": "0.0.0" }, release: true };
    expect(() => createReleaseManifest(source, unreleased)).toThrow(/0\.0\.0/);
  });

  test("the package declares GPL-3.0-only and ships its license text", async () => {
    const manifest = await Bun.file(join(packageDir, "package.json")).json();
    expect(manifest.license).toBe("GPL-3.0-only");
    expect(Object.keys(manifest.peerDependencies)).toEqual(["elysia"]);
    expect(await Bun.file(join(packageDir, "LICENSE")).text()).toContain("GNU GENERAL PUBLIC LICENSE");
  });

  test("the tarball holds only dist, the declarations, README.md, LICENSE and the release manifest", async () => {
    const releaseDir = await mkdtemp(join(tmpdir(), "elysia-auth-release-"));
    try {
      const child = Bun.spawn(["bun", "run", "release:pack", "--dry-run", "--release-dir", releaseDir], {
        cwd: packageDir,
        stdout: "pipe",
        stderr: "pipe",
      });
      const output = `${await new Response(child.stdout).text()}${await new Response(child.stderr).text()}`;
      expect(await child.exited).toBe(0);
      const files = [...output.matchAll(/^packed \S+ (\S+)$/gm)].map(match => match[1] ?? "").toSorted();
      expect(files).toContain("dist/index.js");
      expect(files).toContain("dist/index.d.ts");
      expect(files.filter(file => !file.startsWith("dist/")).toSorted()).toEqual([
        "LICENSE",
        "README.md",
        "package.json",
      ]);
      expect(files.filter(file => file.startsWith("dist/") && !/\.(js|d\.ts|aot\.ts)$/.test(file))).toEqual([]);
      const staged = await Bun.file(join(releaseDir, "package", "package.json")).json();
      expect(JSON.stringify(staged)).not.toMatch(/catalog:|workspace:/);
      expect(staged.dependencies.jose).toMatch(/^\d+\.\d+\.\d+$/);
    } finally {
      await rm(releaseDir, { recursive: true, force: true });
    }
  }, 30_000);
});
