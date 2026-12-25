<script setup lang="ts">
  // Minimal step-up dialog from the socle; lot L6 owns its final design (spec 5.3).
  import { ApiError } from "~/lib/api-error";
  import { problemMessage } from "~/lib/messages";

  const stepUp = useStepUp();
  const code = ref("");
  const error = ref("");
  const busy = ref(false);

  async function submit() {
    if (!/^\d{6}$/.test(code.value)) return;
    busy.value = true;
    error.value = "";
    try {
      const response = await fetch("/api/v1/mfa/challenge", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: code.value }),
      });
      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as { code?: string };
        throw new ApiError({ status: response.status, code: (body.code as ApiError["code"]) ?? "UNKNOWN_ERROR" });
      }
      code.value = "";
      stepUp.settle(true);
    } catch (failure) {
      error.value = problemMessage(failure instanceof ApiError ? failure.code : undefined);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <div
    v-if="stepUp.open.value"
    class="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/40 px-5"
    role="dialog"
    aria-modal="true"
    aria-labelledby="step-up-title"
  >
    <form class="w-full max-w-sm rounded-xl bg-white p-6 shadow-xl" @submit.prevent="submit">
      <h2 id="step-up-title" class="text-lg font-semibold text-slate-950">Confirmer votre identité</h2>
      <p class="mt-2 text-sm text-slate-600">Saisissez le code à 6 chiffres de votre application d'authentification.</p>
      <label for="step-up-code" class="mt-4 block text-sm font-medium text-slate-800">Code</label>
      <UiInput
        id="step-up-code"
        v-model="code"
        class="mt-1"
        inputmode="numeric"
        autocomplete="one-time-code"
        maxlength="6"
      />
      <p v-if="error" class="mt-2 text-sm text-red-700" aria-live="assertive">{{ error }}</p>
      <div class="mt-5 flex justify-end gap-2">
        <UiButton type="button" variant="ghost" @click="stepUp.settle(false)">Annuler</UiButton>
        <UiButton type="submit" :disabled="busy">Valider</UiButton>
      </div>
    </form>
  </div>
</template>
