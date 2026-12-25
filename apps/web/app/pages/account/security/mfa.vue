<script setup lang="ts">
  // MFA (spec 5.3). Not enrolled: password, then QR code and secret, then the code. Enrolled:
  // status and "Remplacer l'appareil", which needs elevation and keeps the old device active until
  // the new one is confirmed. The secret disappears on confirmation or after 10 minutes.
  import type { MfaEnrollmentStarted } from "@neotamia/ntauth-contracts";
  import { ShieldAlert, ShieldCheck } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { formatDate } from "~/lib/format";
  import { MFA_STATE } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import { safeRedirect } from "~/lib/redirect";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Double authentification" });

  const route = useRoute();
  const { v1, call } = useApi();
  const toast = useToast();
  const { refresh: refreshMe } = useMe();
  const status = useAsyncData("account.mfa", () => call(() => v1.mfa.status.get()));
  const returnTo = computed(() =>
    typeof route.query.redirect === "string" ? safeRedirect(route.query.redirect, "") : ""
  );

  const step = ref<"idle" | "password" | "scan" | "done">("idle");
  const password = ref("");
  const code = ref("");
  const enrollment = ref<MfaEnrollmentStarted | null>(null);
  const busy = ref(false);
  const error = ref("");
  const expired = ref(false);
  const countdown = useCountdown();
  let expiryTimer: ReturnType<typeof setTimeout> | undefined;
  onBeforeUnmount(() => clearTimeout(expiryTimer));

  const enrolled = computed(() => status.data.value?.state === "verified");
  // Derived, not watched: server and client must render the same step for a not enrolled account.
  const askPassword = computed(
    () =>
      step.value === "password" ||
      (step.value === "idle" && Boolean(status.data.value) && status.data.value?.state !== "verified")
  );

  function forgetSecret() {
    enrollment.value = null;
    clearTimeout(expiryTimer);
  }

  async function start() {
    if (busy.value) return;
    error.value = "";
    expired.value = false;
    if (!password.value) {
      error.value = "Saisissez votre mot de passe.";
      return;
    }
    busy.value = true;
    try {
      enrollment.value = await call(() => v1.mfa.enrollment.post({ password: password.value }));
      password.value = "";
      step.value = "scan";
      const remaining = new Date(enrollment.value.expiresAt).getTime() - Date.now();
      expiryTimer = setTimeout(
        () => {
          forgetSecret();
          expired.value = true;
          step.value = "password";
        },
        Math.max(0, remaining)
      );
    } catch (failure) {
      const apiError = asApiError(failure);
      error.value =
        apiError.code === "CURRENT_PASSWORD_INVALID"
          ? "Mot de passe incorrect."
          : apiError.code === "MFA_CHALLENGE_REQUIRED"
            ? "Confirmez d'abord votre identité avec votre appareil actuel."
            : apiError.isUnexpected
              ? GENERIC_ERROR_MESSAGE
              : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }

  async function verify() {
    if (busy.value || code.value.length !== 6 || countdown.active.value) return;
    busy.value = true;
    error.value = "";
    try {
      await call(() => v1.mfa.enrollment.verify.post({ code: code.value }));
      forgetSecret();
      step.value = "done";
      code.value = "";
      await Promise.all([status.refresh(), refreshMe()]);
      toast.show("Double authentification activée.");
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "MFA_LOCKED" || apiError.status === 429) countdown.start(apiError.retryAfterSeconds);
      error.value =
        apiError.code === "MFA_CHALLENGE_INVALID"
          ? "Code incorrect. Vérifiez l'heure de votre téléphone et réessayez."
          : apiError.isUnexpected
            ? GENERIC_ERROR_MESSAGE
            : problemMessage(apiError.code);
      code.value = "";
    } finally {
      busy.value = false;
    }
  }

  function replaceDevice() {
    step.value = "password";
    error.value = "";
  }

  function cancel() {
    forgetSecret();
    step.value = enrolled.value ? "idle" : "password";
    code.value = "";
    password.value = "";
    error.value = "";
  }
</script>

<template>
  <div class="max-w-2xl">
    <AppPageHeader
      title="Double authentification"
      description="Un code à 6 chiffres généré par une application d'authentification protège les actions sensibles."
      :back="{ to: '/account/security', label: 'Sécurité' }"
    />

    <AppErrorState v-if="status.error.value" :error="status.error.value" :retry="status.refresh" />
    <div v-else-if="!status.data.value" class="grid gap-3">
      <UiSkeleton class="h-24 w-full rounded-xl" />
      <UiSkeleton class="h-48 w-full rounded-xl" />
    </div>
    <div v-else class="grid gap-6">
      <UiAlert v-if="status.data.value.required && !enrolled" tone="warning" title="Obligatoire pour votre compte">
        Les administrateurs de la plateforme doivent activer la double authentification avant toute action
        d'administration.
      </UiAlert>

      <AppSection v-if="enrolled && step !== 'scan'">
        <div class="flex flex-wrap items-center gap-3">
          <span class="flex size-10 items-center justify-center rounded-full bg-success-soft text-success-ink">
            <ShieldCheck class="size-5" aria-hidden="true" />
          </span>
          <div class="min-w-0 flex-1">
            <p class="text-sm font-semibold text-ink">Double authentification activée</p>
            <p class="text-[0.8125rem] text-ink-muted">
              Votre application d'authentification est votre second facteur.
              <template v-if="status.data.value.enrolledAt">
                Appareil enregistré le {{ formatDate(status.data.value.enrolledAt) }}.
              </template>
            </p>
          </div>
          <UiBadge :tone="MFA_STATE.verified.tone">{{ MFA_STATE.verified.label }}</UiBadge>
        </div>
        <div v-if="step === 'done'" class="mt-4">
          <UiAlert tone="success" live="status">
            Appareil confirmé. Le code secret n'est plus affiché.
            <template v-if="returnTo" #actions>
              <UiButton as-child size="sm"><NuxtLink :to="returnTo">Continuer</NuxtLink></UiButton>
            </template>
          </UiAlert>
        </div>
        <div v-if="!askPassword" class="mt-5 border-t border-line pt-5">
          <p class="text-sm text-ink-muted">
            Nouveau téléphone ? Remplacez l'appareil : l'ancien reste actif tant que le nouveau n'est pas confirmé.
          </p>
          <UiButton variant="secondary" size="sm" class="mt-3" @click="replaceDevice">Remplacer l'appareil</UiButton>
        </div>
      </AppSection>

      <AppSection
        v-if="askPassword"
        :title="enrolled ? 'Remplacer l\'appareil' : 'Activer la double authentification'"
        :description="
          enrolled
            ? 'Cette action demande le mode administrateur, puis votre mot de passe.'
            : 'Étape 1 sur 2 : confirmez votre mot de passe.'
        "
      >
        <UiAlert v-if="expired" tone="warning" class="mb-4">
          L'enrôlement a expiré après 10 minutes. Recommencez pour obtenir un nouveau code.
        </UiAlert>
        <form class="grid max-w-sm gap-4" novalidate @submit.prevent="start">
          <UiField id="mfa-password" label="Mot de passe" :error="error">
            <template #default="{ describedby, invalid }">
              <AppPasswordInput
                id="mfa-password"
                v-model="password"
                autocomplete="current-password"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
          <div class="flex gap-2">
            <UiButton type="submit" :loading="busy">Continuer</UiButton>
            <UiButton v-if="enrolled" type="button" variant="ghost" @click="cancel">Annuler</UiButton>
          </div>
        </form>
      </AppSection>

      <AppSection
        v-if="step === 'scan' && enrollment"
        title="Scannez le code"
        :description="`Étape 2 sur 2 : ajoutez NTAuth à votre application d'authentification, puis saisissez le code affiché.`"
      >
        <div class="grid gap-6 sm:grid-cols-[auto_1fr] sm:items-start">
          <AppQrCode
            class="justify-self-center sm:justify-self-start"
            :value="enrollment.otpauthUri"
            label="Code QR à scanner avec votre application d'authentification"
          />
          <div class="grid gap-5">
            <div>
              <p class="text-sm font-medium text-ink">Impossible de scanner ?</p>
              <p class="mt-1 text-[0.8125rem] text-ink-muted">Saisissez cette clé dans l'application.</p>
              <div class="mt-2 flex items-center gap-1 rounded-lg border border-line bg-surface-2 py-1 pr-1 pl-3">
                <code
                  class="min-w-0 flex-1 font-mono text-sm tracking-wider break-words text-ink"
                  data-testid="mfa-secret"
                >
                  {{ enrollment.secret.match(/.{1,4}/g)?.join(" ") }}
                </code>
                <UiCopyButton :value="enrollment.secret" label="Copier la clé" />
              </div>
              <p class="mt-1.5 text-xs text-ink-subtle">
                Valable jusqu'à <AppRelativeTime :value="enrollment.expiresAt" mode="absolute" />.
              </p>
            </div>
            <form class="grid max-w-xs gap-3" novalidate @submit.prevent="verify">
              <UiField id="mfa-code" label="Code de vérification" :error="error">
                <template #default="{ describedby, invalid }">
                  <AppOtpInput
                    id="mfa-code"
                    v-model="code"
                    :invalid="invalid"
                    :describedby="describedby"
                    :disabled="busy || countdown.active.value"
                    @complete="verify"
                  />
                </template>
              </UiField>
              <p v-if="countdown.active.value" class="text-sm text-ink-muted" aria-live="polite">
                Nouvel essai possible dans {{ formatWait(countdown.remaining.value) }}.
              </p>
              <div class="flex gap-2">
                <UiButton type="submit" :loading="busy" :disabled="code.length !== 6 || countdown.active.value"
                  >Confirmer</UiButton
                >
                <UiButton type="button" variant="ghost" @click="cancel">Annuler</UiButton>
              </div>
            </form>
          </div>
        </div>
      </AppSection>

      <p v-if="!enrolled && step !== 'scan'" class="flex items-start gap-2 text-[0.8125rem] leading-5 text-ink-muted">
        <ShieldAlert class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
        Applications compatibles : toute application TOTP (Aegis, 2FAS, Google Authenticator, 1Password, Bitwarden…).
      </p>
    </div>
  </div>
</template>
