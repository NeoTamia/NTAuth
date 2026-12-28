export const SIGNING_KEY_ROTATION_SECONDS = 90 * 24 * 60 * 60;
// F-04/F-11: grace period must exceed the access-token lifetime (15 min) so
// that tokens minted just before rotation remain verifiable during the grace
// window. 20 minutes = 15 min token lifetime + 5 min clock-skew buffer.
// Short enough that a compromised key stops being trusted quickly.
export const SIGNING_KEY_GRACE_SECONDS = 20 * 60;
