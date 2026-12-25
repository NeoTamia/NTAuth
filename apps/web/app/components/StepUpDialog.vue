<script setup lang="ts">
  // Global MFA step-up (spec 5.3): 6-digit code, paste accepted, submitted at the sixth digit. On
  // success the elevation end is stored for the header and the pending request is replayed once.
  import { ApiError, toApiError } from "~/lib/api-error";
  import { problemMessage } from "~/lib/messages";

  const stepUp = useStepUp();
  const { v1 } = useApi();
  const code = ref("");
  const error = ref("");
  const busy = ref(false);
  const countdown = useCountdown();
  const otp = ref<{ focus: () => void; select: () => void }>();

  watch(
    () => stepUp.open.value,
    open => {
      if (open) {
        code.value = "";
        error.value = "";
      }
    }
  );

  async function submit() {
    if (!/^\d{6}$/.test(code.value) || busy.value || countdown.active.value) return;
    busy.value = true;
    error.value = "";
    try {
      // The raw Eden call, not useApi().call: a failure here must never open this dialog again.
      const result = await v1.mfa.challenge.post({ code: code.value }).catch(() => {
        throw new ApiError({ status: 0, code: "NETWORK_ERROR" });
      });
      if (result.error) throw toApiError(result.error.status, result.error.value, result.response?.headers);
      code.value = "";
      stepUp.settle(true, result.data?.elevatedUntil ?? new Date(Date.now() + 10 * 60_000));
    } catch (failure) {
      const apiError = failure instanceof ApiError ? failure : new ApiError({ status: 0, code: "UNKNOWN_ERROR" });
      if (apiError.code === "AUTHENTICATION_REQUIRED") {
        stepUp.settle(false);
        await navigateTo(`/sign-in?redirect=${encodeURIComponent(useRoute().fullPath)}`);
        return;
      }
      if (apiError.code === "MFA_LOCKED" || apiError.code === "RATE_LIMITED")
        countdown.start(apiError.retryAfterSeconds);
      error.value = problemMessage(apiError.code);
      code.value = "";
      await nextTick();
      otp.value?.focus();
    } finally {
      busy.value = false;
    }
  }

  const open = computed({
    get: () => stepUp.open.value,
    set: value => {
      if (!value) stepUp.settle(false);
    },
  });
</script>

<template>
  <UiDialog
    v-model:open="open"
    title="Confirmer votre identité"
    description="Cette action demande le mode administrateur. Saisissez le code à 6 chiffres affiché par votre application d'authentification."
    size="sm"
  >
    <form novalidate @submit.prevent="submit">
      <UiField id="step-up-code" label="Code de vérification" :error="error">
        <template #default="{ describedby, invalid }">
          <AppOtpInput
            id="step-up-code"
            ref="otp"
            v-model="code"
            autofocus
            :invalid="invalid"
            :describedby="describedby"
            :disabled="busy || countdown.active.value"
            @complete="submit"
          />
        </template>
      </UiField>
      <p v-if="countdown.active.value" class="mt-2 text-sm text-ink-muted" aria-live="polite">
        Nouvel essai possible dans {{ formatWait(countdown.remaining.value) }}.
      </p>
      <p class="mt-3 text-[0.8125rem] leading-5 text-ink-muted">
        Le mode administrateur dure 10 minutes pour cette session.
      </p>
      <div class="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
        <UiButton type="button" variant="secondary" @click="open = false">Annuler</UiButton>
        <UiButton type="submit" :loading="busy" :disabled="code.length !== 6 || countdown.active.value"
          >Valider</UiButton
        >
      </div>
    </form>
  </UiDialog>
</template>
