<script setup lang="ts">
  // Same confirmation whatever the address (no account enumeration, P4).
  import { MailCheck } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE } from "~/lib/messages";

  definePageMeta({ layout: "public" });
  useHead({ title: "Mot de passe oublié" });

  const route = useRoute();
  const { v1, call } = useApi();
  const email = ref(typeof route.query.email === "string" ? route.query.email : "");
  const sent = ref(false);
  const busy = ref(false);
  const error = ref("");
  const countdown = useCountdown();
  const input = ref<{ focus: () => void }>();

  async function submit() {
    if (busy.value || countdown.active.value) return;
    error.value = "";
    if (!/^\S+@\S+\.\S+$/.test(email.value.trim())) {
      error.value = "Saisissez une adresse email valide.";
      input.value?.focus();
      return;
    }
    busy.value = true;
    try {
      await call(() => v1.password.forgot.post({ email: email.value.trim() }));
      sent.value = true;
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.status === 429) {
        countdown.start(apiError.retryAfterSeconds);
        error.value = "Trop de demandes.";
      } else if (apiError.status === 422) {
        error.value = "Saisissez une adresse email valide.";
      } else {
        error.value = GENERIC_ERROR_MESSAGE;
      }
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <section v-if="sent" role="status" data-testid="forgot-sent">
    <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-accent-soft text-accent-ink">
      <MailCheck class="size-5" aria-hidden="true" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Vérifiez votre boîte mail</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">
      Si un compte existe pour <span class="font-medium break-all text-ink">{{ email.trim() }}</span
      >, un lien de réinitialisation vient d'être envoyé. Il est valable 30 minutes et ne peut servir qu'une fois.
    </p>
    <UiButton as-child variant="secondary" class="mt-6 w-full">
      <NuxtLink to="/sign-in">Retour à la connexion</NuxtLink>
    </UiButton>
  </section>
  <section v-else>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Mot de passe oublié</h1>
    <p class="mt-1.5 text-sm leading-6 text-ink-muted">
      Indiquez l'adresse email de votre compte. Nous vous enverrons un lien pour choisir un nouveau mot de passe.
    </p>
    <form class="mt-6 grid gap-4" novalidate @submit.prevent="submit">
      <UiField id="email" label="Email">
        <template #default="{ describedby }">
          <UiInput
            id="email"
            ref="input"
            v-model="email"
            type="email"
            autocomplete="username"
            inputmode="email"
            autocapitalize="off"
            :spellcheck="false"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiAlert v-if="error" tone="danger" live="alert">
        {{ error }}
        <template v-if="countdown.active.value"> Réessayez dans {{ formatWait(countdown.remaining.value) }}.</template>
      </UiAlert>
      <UiButton type="submit" size="lg" class="w-full" :loading="busy" :disabled="countdown.active.value">
        Envoyer le lien
      </UiButton>
    </form>
    <NuxtLink to="/sign-in" class="mt-6 inline-block rounded-sm text-sm text-accent-ink hover:underline">
      Retour à la connexion
    </NuxtLink>
  </section>
</template>
