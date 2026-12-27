// `bun test tooling/release`: selection and checks of the npm release (NTAUTH-131).
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { RELEASE_PACKAGES, atLeast, integrityOf, selectReleases } from "./publish";

const versions = { "@neotamia/permissions": "1.2.0", "@neotamia/elysia-auth": "1.0.3" };

describe("npm release", () => {
  test("permissions is always published before elysia-auth, which depends on it", () => {
    expect(RELEASE_PACKAGES.map(release => release.name)).toEqual(["@neotamia/permissions", "@neotamia/elysia-auth"]);
    const both = selectReleases(["elysia-auth-v1.0.3", "api-v2.0.0", "permissions-v1.2.0"], versions);
    expect(both.map(release => release.name)).toEqual(["@neotamia/permissions", "@neotamia/elysia-auth"]);
  });

  test("only the packages whose Release Please tag points at the commit are selected", () => {
    expect(selectReleases(["elysia-auth-v1.0.3"], versions).map(release => release.name)).toEqual([
      "@neotamia/elysia-auth",
    ]);
    expect(selectReleases(["api-v2.0.0", "web-v0.4.0"], versions)).toEqual([]);
  });

  test("a tag that does not match the package version is refused", () => {
    expect(() => selectReleases(["permissions-v1.1.0"], versions)).toThrow(/does not match/);
  });

  test("the integrity is the registry's sha512 of the tarball bytes", () => {
    const bytes = new TextEncoder().encode("tarball");
    expect(integrityOf(bytes)).toBe(`sha512-${createHash("sha512").update(bytes).digest("base64")}`);
  });

  test("trusted publishing needs npm 11.5.1 or later", () => {
    expect(atLeast("11.5.1", [11, 5, 1])).toBe(true);
    expect(atLeast("11.10.0", [11, 5, 1])).toBe(true);
    expect(atLeast("12.0.0", [11, 5, 1])).toBe(true);
    expect(atLeast("11.5.0", [11, 5, 1])).toBe(false);
    expect(atLeast("10.9.2", [11, 5, 1])).toBe(false);
  });
});
