// Global MFA step-up (spec 5.3): `request()` opens the dialog and resolves true once the session
// is elevated, false if the user cancels. Concurrent requests (several calls answered 403
// MFA_CHALLENGE_REQUIRED at once) share the same dialog and the same outcome, so each call is
// replayed once. The dialog itself is components/StepUpDialog.vue.
let pending: Promise<boolean> | undefined;
let resolvePending: ((elevated: boolean) => void) | undefined;

export function useStepUp() {
  const open = useState("ntauth.step-up.open", () => false);
  /** End of the current elevation, shown in the header ("Mode administrateur : 9 min"). */
  const elevatedUntil = useState<string | null>("ntauth.step-up.until", () => null);
  return {
    open,
    elevatedUntil,
    request(): Promise<boolean> {
      if (pending) return pending;
      open.value = true;
      pending = new Promise(resolve => {
        resolvePending = resolve;
      });
      return pending;
    },
    settle(elevated: boolean, until?: Date | string): void {
      if (elevated && until) elevatedUntil.value = new Date(until).toISOString();
      open.value = false;
      const resolve = resolvePending;
      pending = undefined;
      resolvePending = undefined;
      resolve?.(elevated);
    },
  };
}
