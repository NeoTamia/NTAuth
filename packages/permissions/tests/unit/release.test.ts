import { describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const packageDir = resolve(import.meta.dir, "../..");

describe("published package (NTAUTH-131)", () => {
  test("declares GPL-3.0-only, ships its license text and has no runtime dependency", async () => {
    const manifest = await Bun.file(join(packageDir, "package.json")).json();
    expect(manifest.license).toBe("GPL-3.0-only");
    expect(manifest.dependencies).toBeUndefined();
    expect(manifest.publishConfig).toEqual({ access: "public", provenance: true });
    expect(await Bun.file(join(packageDir, "LICENSE")).text()).toContain("GNU GENERAL PUBLIC LICENSE");
  });

  test("the tarball holds dist, README.md, LICENSE and the release manifest, never the sources or fixtures", async () => {
    const releaseDir = await mkdtemp(join(tmpdir(), "permissions-release-"));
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
      expect(files.filter(file => !file.startsWith("dist/"))).toEqual(["LICENSE", "README.md", "package.json"]);
      expect(files.filter(file => file.startsWith("dist/") && !/\.(js|d\.ts|aot\.ts)$/.test(file))).toEqual([]);
      const staged = await Bun.file(join(releaseDir, "package", "package.json")).json();
      expect(staged.name).toBe("@neotamia/permissions");
      expect(staged.exports).toEqual({
        ".": { types: "./dist/index.d.ts", aot: "./dist/index.aot.ts", default: "./dist/index.js" },
        "./package.json": "./package.json",
      });
      expect(staged).not.toHaveProperty("scripts");
      expect(staged).not.toHaveProperty("devDependencies");
      expect(JSON.stringify(staged)).not.toMatch(/catalog:|workspace:|src\/|fixtures/);
    } finally {
      await rm(releaseDir, { recursive: true, force: true });
    }
  }, 30_000);
});
