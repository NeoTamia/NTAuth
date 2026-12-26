import { describe, expect, test } from "bun:test";
import { maskEmail } from "@/outbox";

// NTAUTH-144: the only clear form of an email recipient stored in the outbox.
const HINT = /^([^@]?•••@[^@]+|•••)$/;

describe("maskEmail", () => {
  test("keeps the first character of the local part and the domain only", () => {
    expect(maskEmail("alice.martin@example.test")).toBe("a•••@example.test");
    expect(maskEmail("é@exemple.fr")).toBe("é•••@exemple.fr");
    expect(maskEmail("😀user@example.test")).toBe("😀•••@example.test");
  });

  test("never returns a full address, and always a shape the database accepts", () => {
    for (const address of ["a@b.c", "alice@example.test", "@example.test", "alice@", "no-at", '"a@b"@c.d']) {
      const hint = maskEmail(address);
      expect(hint).toMatch(HINT);
      if (address.includes("@") && address.indexOf("@") > 1) expect(hint).not.toBe(address);
    }
  });
});
