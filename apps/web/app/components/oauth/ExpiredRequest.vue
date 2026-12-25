<script setup lang="ts">
  // Expired or invalid signed request: no form, no link to the client (its URL is not trusted here).
  import { Clock } from "@lucide/vue";

  withDefaults(defineProps<{ title?: string; message?: string }>(), {
    title: "La demande de connexion a expiré",
    message: "Revenez à l'application et relancez la connexion depuis celle-ci.",
  });
</script>

<template>
  <div role="alert" data-testid="oauth-expired">
    <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-warning-soft text-warning-ink">
      <Clock class="size-5" aria-hidden="true" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">{{ title }}</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">{{ message }}</p>
  </div>
</template>
