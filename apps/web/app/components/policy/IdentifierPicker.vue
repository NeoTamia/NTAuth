<script setup lang="ts">
  // Actions or resources of a statement: chips for the chosen identifiers, a search field backed by
  // the service catalogue (native datalist: keyboard and mobile pickers work as expected), and free
  // entry for wildcards such as `ntscout:report:*`.
  import { X } from "@lucide/vue";
  import { cn } from "~/lib/utils";

  const props = defineProps<{
    id: string;
    label: string;
    modelValue: readonly string[];
    options: readonly { identifier: string; description: string | null }[];
    /** Messages per chip index (validation issues). */
    issues?: ReadonlyMap<number, string>;
    error?: string;
    disabled?: boolean;
    placeholder?: string;
  }>();
  const emit = defineEmits<{ "update:modelValue": [value: string[]] }>();
  const text = ref("");
  const input = ref<{ focus: () => void }>();

  const available = computed(() => props.options.filter(option => !props.modelValue.includes(option.identifier)));
  const describedby = computed(() =>
    [props.error ? `${props.id}-error` : "", `${props.id}-hint`].filter(Boolean).join(" ")
  );

  function add() {
    const value = text.value.trim();
    if (!value) return;
    if (!props.modelValue.includes(value)) emit("update:modelValue", [...props.modelValue, value]);
    text.value = "";
    input.value?.focus();
  }

  function remove(index: number) {
    emit(
      "update:modelValue",
      props.modelValue.filter((_, position) => position !== index)
    );
  }
</script>

<template>
  <div class="grid gap-1.5">
    <label :for="id" class="text-sm font-medium text-ink">{{ label }}</label>
    <ul v-if="modelValue.length" class="flex flex-wrap gap-1.5" :aria-label="`${label} choisies`">
      <li
        v-for="(value, index) in modelValue"
        :key="`${value}-${index}`"
        :class="
          cn(
            'inline-flex max-w-full items-center gap-1 rounded-md border py-0.5 pr-0.5 pl-2 font-mono text-xs',
            issues?.has(index) ? 'border-danger/60 bg-danger-soft text-danger-ink' : 'border-line bg-surface-2 text-ink'
          )
        "
      >
        <span class="truncate">{{ value }}</span>
        <button
          v-if="!disabled"
          type="button"
          class="flex size-5 shrink-0 items-center justify-center rounded text-ink-subtle hover:bg-surface-3 hover:text-ink"
          :aria-label="`Retirer ${value}`"
          @click="remove(index)"
        >
          <X class="size-3" aria-hidden="true" />
        </button>
      </li>
    </ul>
    <div v-if="!disabled" class="flex gap-2">
      <UiInput
        :id="id"
        ref="input"
        v-model="text"
        :list="`${id}-options`"
        :placeholder="placeholder ?? 'Rechercher dans le catalogue'"
        autocomplete="off"
        :spellcheck="false"
        autocapitalize="off"
        :invalid="Boolean(error)"
        :describedby="describedby"
        class="font-mono"
        @keydown.enter.prevent="add"
      />
      <UiButton type="button" variant="secondary" :disabled="!text.trim()" @click="add">Ajouter</UiButton>
      <datalist :id="`${id}-options`">
        <option v-for="option in available" :key="option.identifier" :value="option.identifier">
          {{ option.description ?? option.identifier }}
        </option>
      </datalist>
    </div>
    <p :id="`${id}-hint`" class="text-[0.8125rem] leading-5 text-ink-muted">
      <template v-if="disabled && modelValue.length === 0">Aucune entrée.</template>
      <template v-else-if="!disabled"
        >Choisissez une entrée du catalogue ou saisissez un joker final, par exemple
        <code class="font-mono">service:*</code>.</template
      >
    </p>
    <ul
      v-if="issues?.size"
      class="grid gap-0.5 text-[0.8125rem] leading-5 font-medium text-danger-ink"
      aria-live="polite"
    >
      <li v-for="[index, message] in issues" :key="index">
        « {{ modelValue[index] ?? `entrée ${index + 1}` }} » {{ message }}
      </li>
    </ul>
    <p
      v-if="error"
      :id="`${id}-error`"
      class="text-[0.8125rem] leading-5 font-medium text-danger-ink"
      aria-live="polite"
    >
      {{ error }}
    </p>
  </div>
</template>
