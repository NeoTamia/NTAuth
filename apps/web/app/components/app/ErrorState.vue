<script setup lang="ts">
  // Recoverable failure of a page or a block (spec 5.1): forbidden and not found get their own
  // wording; unexpected errors show the generic message, the copyable request ID and "Réessayer".
  import { CircleAlert, Lock, SearchX } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  const props = defineProps<{ error: unknown; retry?: () => unknown; compact?: boolean }>();
  const failure = computed(() => asApiError(props.error));
  const kind = computed(() =>
    failure.value.status === 403 && failure.value.code !== "MFA_CHALLENGE_REQUIRED"
      ? "forbidden"
      : failure.value.status === 404
        ? "not-found"
        : "error"
  );
  const title = computed(
    () =>
      ({
        forbidden: "Accès refusé",
        "not-found": "Introuvable",
        error: failure.value.isUnexpected ? "Une erreur est survenue" : "Action impossible",
      })[kind.value]
  );
  const message = computed(() =>
    kind.value === "forbidden"
      ? "Vous n'avez pas les droits nécessaires pour voir cette page. Demandez l'accès à un administrateur."
      : kind.value === "not-found"
        ? "Cette ressource n'existe pas ou n'est pas accessible avec votre compte."
        : failure.value.isUnexpected
          ? GENERIC_ERROR_MESSAGE
          : problemMessage(failure.value.code)
  );
  const icon = computed(() => ({ forbidden: Lock, "not-found": SearchX, error: CircleAlert })[kind.value]);

  // A page rendered on the server cannot open the step-up dialog: once in the browser, ask for the
  // code and retry, as `useApi().call` does for client-side calls.
  const stepUp = useStepUp();
  const needsElevation = computed(() => failure.value.code === "MFA_CHALLENGE_REQUIRED");
  async function elevateAndRetry() {
    if (await stepUp.request()) await props.retry?.();
  }
  onMounted(() => {
    if (needsElevation.value && props.retry) void elevateAndRetry();
  });
</script>

<template>
  <div
    v-if="needsElevation"
    :class="compact ? 'py-6' : 'rounded-xl border border-line bg-surface px-5 py-10'"
    role="status"
  >
    <div class="mx-auto flex max-w-md flex-col items-center text-center">
      <div class="mb-3 flex size-10 items-center justify-center rounded-full bg-accent-soft text-accent-ink">
        <Lock class="size-5" aria-hidden="true" />
      </div>
      <p class="text-sm font-semibold text-ink">Mode administrateur requis</p>
      <p class="mt-1 text-sm leading-6 text-ink-muted">
        Confirmez votre identité avec votre code de double authentification pour afficher cette page.
      </p>
      <UiButton v-if="retry" class="mt-4" @click="elevateAndRetry">Confirmer mon identité</UiButton>
    </div>
  </div>
  <div v-else :class="compact ? 'py-6' : 'rounded-xl border border-line bg-surface px-5 py-10'" role="alert">
    <div class="mx-auto flex max-w-md flex-col items-center text-center">
      <div class="mb-3 flex size-10 items-center justify-center rounded-full bg-surface-2 text-ink-muted">
        <component :is="icon" class="size-5" aria-hidden="true" />
      </div>
      <p class="text-sm font-semibold text-ink">{{ title }}</p>
      <p class="mt-1 text-sm leading-6 text-ink-muted">{{ message }}</p>
      <div
        v-if="failure.requestId && failure.isUnexpected"
        class="mt-3 inline-flex max-w-full items-center gap-1 rounded-md bg-surface-2 py-0.5 pr-0.5 pl-2 text-xs text-ink-muted"
      >
        <span class="shrink-0">Référence</span>
        <code class="truncate font-mono text-ink" data-testid="request-id">{{ failure.requestId }}</code>
        <UiCopyButton :value="failure.requestId" label="Copier la référence" />
      </div>
      <UiButton v-if="retry && kind === 'error'" variant="secondary" class="mt-4" @click="retry()">Réessayer</UiButton>
    </div>
  </div>
</template>
