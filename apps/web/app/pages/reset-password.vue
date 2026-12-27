<script setup lang="ts">
  // Reset with the token of the email link (`#token=`, 30 min, single use). Success closes every
  // session (P4), so the page sends the person back to /sign-in.
  import { CircleCheck } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE } from "~/lib/messages";

  definePageMeta({ layout: "public" });
  useHead({ title: "Nouveau mot de passe" });

  const { v1, call } = useApi();
  const { token, ready } = useFragmentToken();
  const password = ref("");
  const confirmation = ref("");
  const busy = ref(false);
  const done = ref(false);
  const invalid = ref(false);
  const error = ref("");
  const countdown = useCountdown();
  const valid = computed(
    () => password.value.length >= 12 && password.value.length <= 128 && password.value === confirmation.value
  );

  async function submit() {
    if (busy.value || !token.value) return;
    error.value = "";
    if (!valid.value) {
      error.value = "Le mot de passe doit respecter les règles ci-dessous.";
      return;
    }
    busy.value = true;
    try {
      await call(() => v1.password.reset.post({ token: token.value as string, password: password.value }));
      done.value = true;
      password.value = "";
      confirmation.value = "";
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "PASSWORD_RESET_INVALID") invalid.value = true;
      else if (apiError.status === 429) {
        countdown.start(apiError.retryAfterSeconds);
        error.value = "Trop de tentatives.";
      } else if (apiError.status === 422) error.value = "Le mot de passe doit respecter les règles ci-dessous.";
      else error.value = GENERIC_ERROR_MESSAGE;
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <div v-if="!ready" class="grid gap-3" aria-busy="true">
    <UiSkeleton class="h-7 w-2/3" />
    <UiSkeleton class="h-4 w-full" />
    <UiSkeleton class="mt-4 h-11 w-full" />
  </div>
  <section v-else-if="done" role="status" data-testid="reset-done">
    <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-success-soft text-success-ink">
      <CircleCheck class="size-5" aria-hidden="true" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Mot de passe modifié</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">
      Toutes vos sessions ont été fermées par sécurité. Connectez-vous avec votre nouveau mot de passe.
    </p>
    <UiButton as-child size="lg" class="mt-6 w-full">
      <NuxtLink to="/sign-in">Se connecter</NuxtLink>
    </UiButton>
  </section>
  <section v-else-if="!token || invalid" role="alert" data-testid="reset-invalid">
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Ce lien n'est plus valable</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">
      Les liens de réinitialisation expirent après 30 minutes et ne servent qu'une fois. Demandez-en un nouveau.
    </p>
    <UiButton as-child size="lg" class="mt-6 w-full">
      <NuxtLink to="/forgot-password">Demander un nouveau lien</NuxtLink>
    </UiButton>
  </section>
  <section v-else>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Choisissez un nouveau mot de passe</h1>
    <p class="mt-1.5 text-sm leading-6 text-ink-muted">Il remplacera l'ancien sur tous vos appareils.</p>
    <form class="mt-6 grid gap-4" novalidate @submit.prevent="submit">
      <UiField id="new-password" label="Nouveau mot de passe">
        <template #default="{ invalid: fieldInvalid }">
          <AppPasswordInput
            id="new-password"
            v-model="password"
            autocomplete="new-password"
            :invalid="fieldInvalid"
            describedby="password-rules"
          />
        </template>
      </UiField>
      <UiField id="confirm-password" label="Confirmer le mot de passe">
        <AppPasswordInput
          id="confirm-password"
          v-model="confirmation"
          autocomplete="new-password"
          describedby="password-rules"
        />
      </UiField>
      <AppPasswordRules id="password-rules" :password="password" :confirmation="confirmation" />
      <UiAlert v-if="error" tone="danger" live="alert">
        {{ error }}
        <template v-if="countdown.active.value"> Réessayez dans {{ formatWait(countdown.remaining.value) }}.</template>
      </UiAlert>
      <UiButton type="submit" size="lg" class="w-full" :loading="busy" :disabled="countdown.active.value">
        Enregistrer le mot de passe
      </UiButton>
    </form>
  </section>
</template>
