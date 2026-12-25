<script setup lang="ts">
  import type { HTMLAttributes } from "vue";
  import { cn } from "~/lib/utils";

  interface Props {
    class?: HTMLAttributes["class"];
    id?: string;
    rows?: number;
    disabled?: boolean;
    readonly?: boolean;
    placeholder?: string;
    invalid?: boolean;
    describedby?: string;
    spellcheck?: boolean;
    maxlength?: number;
  }

  const props = withDefaults(defineProps<Props>(), { rows: 4, invalid: false, spellcheck: undefined });
  const model = defineModel<string>({ default: "" });
</script>

<template>
  <textarea
    :id="props.id"
    v-model="model"
    :rows="props.rows"
    :class="
      cn(
        'w-full rounded-lg border border-line-strong bg-surface px-3.5 py-2.5 text-base text-ink sm:text-sm',
        'transition-[border-color,box-shadow] duration-150 placeholder:text-ink-subtle',
        'focus:border-accent focus:outline-none focus:ring-3 focus:ring-accent/20',
        'disabled:cursor-not-allowed disabled:bg-surface-2 read-only:bg-surface-2',
        'aria-invalid:border-danger aria-invalid:focus:ring-danger/20',
        props.class
      )
    "
    :disabled="props.disabled"
    :readonly="props.readonly"
    :placeholder="props.placeholder"
    :spellcheck="props.spellcheck"
    :maxlength="props.maxlength"
    :aria-invalid="props.invalid ? 'true' : undefined"
    :aria-describedby="props.describedby"
  />
</template>
