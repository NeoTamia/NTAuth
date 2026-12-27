// SEC-34 redirect URI policy: https everywhere, http only on the exact loopback hosts (RFC 8252).
import { describe, expect, test } from "bun:test";
import { isLoopbackHttpUrl, redirectUriIssues, redirectUriProblem } from "@/auth/oauth/redirect-uris";

describe("SEC-34 redirect URIs", () => {
  test.each([
    "https://ntscout.example.test/callback",
    "https://ntscout.example.test:8443/auth/callback?app=1",
    "http://localhost/callback",
    "http://localhost:3000/callback",
    "http://127.0.0.1:49152/callback",
    "http://127.0.0.1/",
    "http://[::1]:8080/callback",
    "http://[::1]/",
  ])("SEC-34 accepts %s", uri => {
    expect(redirectUriProblem(uri)).toBeUndefined();
  });

  test.each([
    ["http://ntscout.example.test/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://localhost.evil.com/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://127.0.0.1.nip.io/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://localhost./callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://127.0.0.2/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://0.0.0.0:3000/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://[::ffff:127.0.0.1]/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["http://localhost@evil.com/callback", "Must not contain credentials"],
    ["http://user:pass@127.0.0.1/callback", "Must not contain credentials"],
    ["https://localhost@evil.com/callback", "Must not contain credentials"],
    ["http://localhost:3000/callback#token", "Must not contain a fragment"],
    ["http://127.0.0.1/callback#", "Must not contain a fragment"],
    ["https://ntscout.example.test/cb#x", "Must not contain a fragment"],
    ["https://*.example.test/cb", "Must not contain a wildcard"],
    ["ntscout://callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["javascript:alert(1)", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["file:///etc/passwd", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["ftp://127.0.0.1/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["ws://localhost:3000/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    ["/callback", "Must be an absolute URL"],
    ["localhost:3000/callback", "Must use https (http only on localhost, 127.0.0.1 or [::1])"],
    // Forms that URL would rewrite into a loopback host are not stored: the match is byte for byte.
    ["http://LOCALHOST:3000/callback", "Must be in normalized form"],
    ["http://0x7f000001/callback", "Must be in normalized form"],
    ["http://[0:0:0:0:0:0:0:1]/callback", "Must be in normalized form"],
    ["http://127.0.0.1:80/callback", "Must be in normalized form"],
    ["http://localhost:3000", "Must be in normalized form"],
    ["https://NTScout.example.test/cb", "Must be in normalized form"],
  ])("SEC-34 refuses %s", (uri, message) => {
    expect(redirectUriProblem(uri)).toBe(message);
  });

  test("SEC-34 Better Auth's insecure-URI hook accepts only http on an exact loopback host", () => {
    expect(isLoopbackHttpUrl(new URL("http://127.0.0.1:5173/callback"))).toBe(true);
    expect(isLoopbackHttpUrl(new URL("http://[::1]:5173/callback"))).toBe(true);
    expect(isLoopbackHttpUrl(new URL("http://localhost/callback"))).toBe(true);
    for (const uri of [
      "https://localhost/callback",
      "http://localhost.evil.com/callback",
      "http://127.0.0.1.nip.io/callback",
      "http://localhost@evil.com/callback",
      "http://a:b@localhost/callback",
      "http://localhost/callback#x",
      "http://192.168.1.50:8000/callback",
    ]) {
      expect({ uri, allowed: isLoopbackHttpUrl(new URL(uri)) }).toEqual({ uri, allowed: false });
    }
  });

  test("SEC-34 issues point at each faulty entry and at duplicates", () => {
    expect(
      redirectUriIssues("redirectUris", [
        "http://127.0.0.1:4000/callback",
        "http://evil.example.test/callback",
        "http://127.0.0.1:4000/callback",
      ])
    ).toEqual([
      {
        path: "/redirectUris/1",
        code: "redirect_uri",
        message: "Must use https (http only on localhost, 127.0.0.1 or [::1])",
      },
      { path: "/redirectUris", code: "uniqueItems", message: "Duplicate URI" },
    ]);
  });
});
