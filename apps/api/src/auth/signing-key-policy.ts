export const SIGNING_KEY_ROTATION_SECONDS = 90 * 24 * 60 * 60;
// Emergency rotation: short grace period. A compromised key must stop being
// trusted quickly — 24h was too long for an emergency revocation (F-04).
export const SIGNING_KEY_GRACE_SECONDS = 5 * 60;
