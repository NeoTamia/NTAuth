// Global MFA step-up (spec 5.3): `request()` opens the dialog and resolves true once the session
// is elevated, false if the user cancels. The dialog itself is components/StepUpDialog.vue.
let pending: ((elevated: boolean) => void) | undefined;

export function useStepUp() {
  const open = useState("ntauth.step-up.open", () => false);
  /** End of the current elevation, shown in the header ("Mode administrateur : 9 min"). */
  const elevatedUntil = useState<string | null>("ntauth.step-up.until", () => null);
  return {
    open,
    elevatedUntil,
    request(): Promise<boolean> {
      pending?.(false);
      open.value = true;
      return new Promise(resolve => {
        pending = resolve;
      });
    },
    settle(elevated: boolean, until?: Date | string): void {
      if (elevated && until) elevatedUntil.value = new Date(until).toISOString();
      open.value = false;
      pending?.(elevated);
      pending = undefined;
    },
  };
}
