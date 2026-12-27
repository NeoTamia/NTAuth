// Signing keys change rarely (first key, 90-day lazy rotation, emergency rotation). Every change in
// this process bumps a generation that verifiers compare with the one they loaded, so a new key is
// accepted on the next request without a reload per request (SEC-14). Multi-instance APIs are out of
// scope for V1; another process's new key is still found through the unknown-`kid` reload.
let generation = 0;

export function signingKeysGeneration(): number {
  return generation;
}

export function notifySigningKeysChanged(): void {
  generation += 1;
}
