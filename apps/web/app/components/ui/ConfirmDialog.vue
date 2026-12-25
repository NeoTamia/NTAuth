<script setup lang="ts">
  // Destructive confirmation (spec 5.1): the title names the target and the scope, the body lists
  // the consequences, and `confirmText` (an email) must be typed exactly before confirming.
  import { ApiError } from "~/lib/api-error";
  import { problemMessage } from "~/lib/messages";

  const props = withDefaults(
    defineProps<{
      title: string;
      description?: string;
      confirmLabel: string;
      tone?: "danger" | "primary";
      confirmText?: string;
      consequences?: readonly string[];
      action: () => Promise<unknown>;
    }>(),
    { tone: "danger" }
  );
  const emit = defineEmits<{ done: [] }>();
  const open = defineModel<boolean>("open", { default: false });
  const typed = ref("");
  const busy = ref(false);
  const error = ref("");

  watch(open, value => {
    if (value) {
      typed.value = "";
      error.value = "";
    }
  });

  const blocked = computed(() => Boolean(props.confirmText) && typed.value.trim() !== props.confirmText);

  async function confirm() {
    if (blocked.value) return;
    busy.value = true;
    error.value = "";
    try {
      await props.action();
      open.value = false;
      emit("done");
    } catch (failure) {
      error.value = problemMessage(failure instanceof ApiError ? failure.code : undefined);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <UiDialog v-model:open="open" :title="title" :description="description" size="md">
    <ul v-if="consequences?.length" class="grid gap-1.5 text-sm text-ink-muted">
      <li v-for="item in consequences" :key="item" class="flex gap-2">
        <span class="mt-2 size-1 shrink-0 rounded-full bg-ink-subtle" aria-hidden="true" />
        <span>{{ item }}</span>
      </li>
    </ul>
    <slot />
    <UiField v-if="confirmText" id="confirm-text" :label="`Saisissez ${confirmText} pour confirmer`" class="mt-4">
      <template #default="{ describedby }">
        <UiInput
          id="confirm-text"
          v-model="typed"
          autocomplete="off"
          :spellcheck="false"
          autocapitalize="off"
          :describedby="describedby"
        />
      </template>
    </UiField>
    <UiAlert v-if="error" tone="danger" live="alert" class="mt-4">{{ error }}</UiAlert>
    <template #footer>
      <UiButton variant="secondary" :disabled="busy" @click="open = false">Annuler</UiButton>
      <UiButton
        :variant="tone === 'danger' ? 'danger' : 'primary'"
        :loading="busy"
        :disabled="blocked"
        @click="confirm"
      >
        {{ confirmLabel }}
      </UiButton>
    </template>
  </UiDialog>
</template>
