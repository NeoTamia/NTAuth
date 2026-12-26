// SEC-32: X-Forwarded-For is only trusted when the TCP peer is a configured proxy.
import { isIP } from "node:net";

export interface Cidr {
  family: 4 | 6;
  bytes: Uint8Array;
  prefix: number;
}

function hexGroups(part: string): number[] {
  return part ? part.split(":").map(group => Number.parseInt(group, 16)) : [];
}

function ipBytes(address: string): { family: 4 | 6; bytes: Uint8Array } | undefined {
  const value = address.startsWith("::ffff:") && isIP(address.slice(7)) === 4 ? address.slice(7) : address;
  const family = isIP(value);
  if (family === 4) return { family: 4, bytes: Uint8Array.from(value.split(".").map(Number)) };
  if (family !== 6) return undefined;
  const [head = "", tail = ""] = value.split("::");
  const left = hexGroups(head);
  const right = hexGroups(tail);
  const groups = value.includes("::") ? [...left, ...Array(8 - left.length - right.length).fill(0), ...right] : left;
  const bytes = new Uint8Array(16);
  groups.forEach((group, index) => {
    bytes[index * 2] = (group >> 8) & 255;
    bytes[index * 2 + 1] = group & 255;
  });
  return { family: 6, bytes };
}

export function parseCidrList(value: string): Cidr[] {
  return value
    .split(",")
    .map(entry => entry.trim())
    .filter(Boolean)
    .map(entry => {
      const [address = "", prefixText] = entry.split("/");
      const parsed = ipBytes(address);
      if (!parsed) throw new Error("invalid CIDR");
      const max = parsed.family === 4 ? 32 : 128;
      const prefix = prefixText === undefined ? max : Number(prefixText);
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) throw new Error("invalid CIDR");
      return { family: parsed.family, bytes: parsed.bytes, prefix };
    });
}

export function isInCidrs(address: string, cidrs: readonly Cidr[]): boolean {
  const parsed = ipBytes(address);
  if (!parsed) return false;
  return cidrs.some(cidr => {
    if (cidr.family !== parsed.family) return false;
    for (let bit = 0; bit < cidr.prefix; bit += 1) {
      const byte = bit >> 3;
      const mask = 0x80 >> (bit & 7);
      if (((cidr.bytes[byte] ?? 0) & mask) !== ((parsed.bytes[byte] ?? 0) & mask)) return false;
    }
    return true;
  });
}

/**
 * Client IP for rate limits: the peer address, or the rightmost untrusted hop of X-Forwarded-For
 * when the peer is a trusted proxy. A spoofed header from an untrusted peer is ignored.
 */
export function resolveClientIp(
  peer: string | undefined,
  forwardedFor: string | null,
  trusted: readonly Cidr[]
): string {
  const peerAddress = peer ?? "unknown";
  if (!forwardedFor || !isInCidrs(peerAddress, trusted)) return peerAddress;
  const hops = forwardedFor
    .split(",")
    .map(hop => hop.trim())
    .filter(Boolean);
  for (let index = hops.length - 1; index >= 0; index -= 1) {
    const hop = hops[index] as string;
    if (!isIP(hop)) return peerAddress;
    if (!isInCidrs(hop, trusted)) return hop;
  }
  return hops[0] ?? peerAddress;
}
