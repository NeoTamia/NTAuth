<script setup lang="ts">
  // Native select: keyboard, screen reader and mobile pickers behave as the platform expects.
  import { ChevronDown } from "@lucide/vue";
  import type { HTMLAttributes } from "vue";
  import { cn } from "~/lib/utils";

  interface Props {
    class?: HTMLAttributes["class"];
    id?: string;
    name?: string;
    disabled?: boolean;
    invalid?: boolean;
    describedby?: string;
    options: readonly { value: string; label: string; disabled?: boolean }[];
    placeholder?: string;
  }

  const props = withDefaults(defineProps<Props>(), { invalid: false });
  const model = defineModel<string>({ default: "" });
</script>

<template>
  <div :class="cn('relative', props.class)">
    <select
      :id="props.id"
      v-model="model"
      :name="props.name"
      :disabled="props.disabled"
      :aria-invalid="props.invalid ? 'true' : undefined"
      :aria-describedby="props.describedby"
      class="h-11 w-full appearance-none rounded-lg border border-line-strong bg-surface pr-9 pl-3.5 text-base text-ink transition-[border-color,box-shadow] duration-150 focus:border-accent focus:ring-3 focus:ring-accent/20 focus:outline-none disabled:cursor-not-allowed disabled:bg-surface-2 disabled:text-ink-subtle aria-invalid:border-danger sm:h-10 sm:text-sm"
    >
      <option v-if="props.placeholder !== undefined" value="">{{ props.placeholder }}</option>
      <option v-for="option in props.options" :key="option.value" :value="option.value" :disabled="option.disabled">
        {{ option.label }}
      </option>
    </select>
    <ChevronDown
      class="pointer-events-none absolute top-1/2 right-3 size-4 -translate-y-1/2 text-ink-subtle"
      aria-hidden="true"
    />
  </div>
</template>
