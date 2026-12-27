<script setup lang="ts">
  // Non-redirectable OAuth errors (unknown client, invalid redirect URI): a human title, the OAuth
  // code and the request ID, and on purpose no link to the client, whose URL cannot be trusted.
  import { OctagonAlert } from "@lucide/vue";
  import { OAUTH_ERRORS } from "~/lib/labels";

  definePageMeta({ layout: "public" });
  useHead({ title: "Connexion impossible" });

  const route = useRoute();
  const code = computed(() => {
    const value = route.query.error;
    return typeof value === "string" && /^[a-z_]{1,64}$/.test(value) ? value : "server_error";
  });
  const requestId = computed(() => {
    const value = route.query.request_id ?? route.query.requestId;
    return typeof value === "string" && /^[0-9a-f-]{36}$/i.test(value) ? value : undefined;
  });
  const message = computed(() => OAUTH_ERRORS[code.value] ?? "La demande de connexion n'a pas pu aboutir.");
</script>

<template>
  <section role="alert" data-testid="oauth-error">
    <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-danger-soft text-danger-ink">
      <OctagonAlert class="size-5" aria-hidden="true" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Connexion impossible</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">{{ message }}</p>
    <p class="mt-2 text-sm leading-6 text-ink-muted">
      Revenez à l'application que vous utilisiez et signalez ce problème à son administrateur.
    </p>
    <dl class="mt-5 grid gap-2 rounded-lg border border-line bg-surface-2 p-3.5 text-[0.8125rem]">
      <div class="flex items-center justify-between gap-3">
        <dt class="text-ink-muted">Code</dt>
        <dd>
          <code class="font-mono text-ink">{{ code }}</code>
        </dd>
      </div>
      <div v-if="requestId" class="flex items-center justify-between gap-3">
        <dt class="text-ink-muted">Référence</dt>
        <dd class="flex min-w-0 items-center gap-1">
          <code class="truncate font-mono text-ink">{{ requestId }}</code>
          <UiCopyButton :value="requestId" label="Copier la référence" />
        </dd>
      </div>
    </dl>
  </section>
</template>
