// Success and information feedback after an action (spec 5.1), announced by components/app/Toaster.vue.
export interface Toast {
  id: number;
  message: string;
  tone: "success" | "info" | "danger";
}

let nextId = 1;

export function useToast() {
  const toasts = useState<Toast[]>("ntauth.toasts", () => []);
  function dismiss(id: number) {
    toasts.value = toasts.value.filter(toast => toast.id !== id);
  }
  function show(message: string, tone: Toast["tone"] = "success") {
    const id = nextId++;
    toasts.value = [...toasts.value.slice(-2), { id, message, tone }];
    if (import.meta.client) setTimeout(() => dismiss(id), 5000);
  }
  return { toasts, show, dismiss };
}
