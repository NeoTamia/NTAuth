<script setup lang="ts">
  // A client secret shown once (spec 5.5): copy button, warning, and a dialog that only closes after
  // the administrator confirms the secret is stored.
  const props = defineProps<{ clientId: string; secret: string | null }>();
  const emit = defineEmits<{ close: [] }>();
  const stored = ref(false);
  const open = computed({
    get: () => props.secret !== null,
    set: value => {
      if (!value && stored.value) emit("close");
    },
  });
  watch(
    () => props.secret,
    () => (stored.value = false)
  );
</script>

<template>
  <UiDialog v-model:open="open" :title="`Secret du client ${clientId}`" persistent size="md">
    <UiAlert tone="warning" title="Affiché une seule fois">
      Copiez ce secret maintenant et stockez-le dans le gestionnaire de secrets de l'application. NTAuth ne le conserve
      que sous forme de hash : il ne pourra plus être affiché.
    </UiAlert>
    <div class="mt-4 flex items-center gap-1 rounded-lg border border-line bg-surface-2 py-1 pr-1 pl-3">
      <code class="min-w-0 flex-1 font-mono text-[0.8125rem] break-all text-ink" data-testid="client-secret">{{
        secret
      }}</code>
      <UiCopyButton v-if="secret" :value="secret" label="Copier le secret" />
    </div>
    <label class="mt-4 flex cursor-pointer items-start gap-2.5 text-sm text-ink">
      <input
        v-model="stored"
        type="checkbox"
        class="mt-0.5 size-4 shrink-0 rounded border-line-strong accent-(--accent)"
      />
      J'ai stocké ce secret dans un endroit sûr.
    </label>
    <template #footer>
      <UiButton :disabled="!stored" @click="emit('close')">Fermer</UiButton>
    </template>
  </UiDialog>
</template>
