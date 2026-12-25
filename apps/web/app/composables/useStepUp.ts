// Global MFA step-up (spec 5.3): `request()` opens the dialog and resolves true once the session
// is elevated, false if the user cancels. The dialog itself is components/StepUpDialog.vue (L6).
let pending: ((elevated: boolean) => void) | undefined;

export function useStepUp() {
  const open = useState("ntauth.step-up.open", () => false);
  return {
    open,
    request(): Promise<boolean> {
      pending?.(false);
      open.value = true;
      return new Promise(resolve => {
        pending = resolve;
      });
    },
    settle(elevated: boolean): void {
      open.value = false;
      pending?.(elevated);
      pending = undefined;
    },
  };
}
