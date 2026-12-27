const base64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: "S256";
}

/** RFC 7636 S256 challenge of a verifier. */
export async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64Url(new Uint8Array(digest));
}

export async function createPkcePair(): Promise<PkcePair> {
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(48)));
  return { verifier, challenge: await pkceChallenge(verifier), method: "S256" };
}

/** Opaque `state` or `nonce` value for authorization requests. */
export function randomState(): string {
  return base64Url(crypto.getRandomValues(new Uint8Array(24)));
}
