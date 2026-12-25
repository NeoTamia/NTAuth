<script setup lang="ts">
  import { Eye, EyeOff } from "@lucide/vue";

  defineProps<{
    id: string;
    name?: string;
    autocomplete: "current-password" | "new-password";
    invalid?: boolean;
    describedby?: string;
    disabled?: boolean;
  }>();
  const model = defineModel<string>({ default: "" });
  const visible = ref(false);
  const input = ref<{ focus: () => void }>();
  defineExpose({ focus: () => input.value?.focus() });
</script>

<template>
  <div class="relative">
    <UiInput
      :id="id"
      ref="input"
      v-model="model"
      :name="name"
      :type="visible ? 'text' : 'password'"
      :autocomplete="autocomplete"
      :invalid="invalid"
      :describedby="describedby"
      :disabled="disabled"
      :spellcheck="false"
      autocapitalize="off"
      maxlength="128"
      class="pr-11"
    />
    <button
      type="button"
      class="absolute top-1/2 right-1.5 flex size-8 -translate-y-1/2 items-center justify-center rounded-md text-ink-subtle hover:bg-surface-2 hover:text-ink"
      :aria-label="visible ? 'Masquer les caractères' : 'Afficher les caractères'"
      :aria-pressed="visible"
      :aria-controls="id"
      @click="visible = !visible"
    >
      <EyeOff v-if="visible" class="size-4" aria-hidden="true" />
      <Eye v-else class="size-4" aria-hidden="true" />
    </button>
  </div>
</template>
