<script setup lang="ts">
  import type { HTMLAttributes, InputHTMLAttributes } from "vue";
  import { cn } from "~/lib/utils";

  interface Props {
    class?: HTMLAttributes["class"];
    disabled?: boolean;
    readonly?: boolean;
    id?: string;
    name?: string;
    maxlength?: InputHTMLAttributes["maxlength"];
    minlength?: InputHTMLAttributes["minlength"];
    placeholder?: string;
    required?: boolean;
    type?: string;
    autocomplete?: string;
    inputmode?: InputHTMLAttributes["inputmode"];
    invalid?: boolean;
    describedby?: string;
    spellcheck?: boolean;
    autocapitalize?: string;
  }

  const props = withDefaults(defineProps<Props>(), { type: "text", invalid: false, spellcheck: undefined });
  const model = defineModel<string>({ default: "" });
  const input = ref<HTMLInputElement>();
  defineExpose({ focus: () => input.value?.focus() });
</script>

<template>
  <input
    :id="props.id"
    ref="input"
    v-model="model"
    :class="
      cn(
        'h-11 w-full min-w-0 rounded-lg border border-line-strong bg-surface px-3.5 text-base text-ink sm:h-10 sm:text-sm',
        'transition-[border-color,box-shadow] duration-150 placeholder:text-ink-subtle',
        'focus:border-accent focus:outline-none focus:ring-3 focus:ring-accent/20',
        'disabled:cursor-not-allowed disabled:bg-surface-2 disabled:text-ink-subtle read-only:bg-surface-2',
        'aria-invalid:border-danger aria-invalid:focus:ring-danger/20',
        props.class
      )
    "
    :name="props.name"
    :disabled="props.disabled"
    :readonly="props.readonly"
    :maxlength="props.maxlength"
    :minlength="props.minlength"
    :placeholder="props.placeholder"
    :required="props.required"
    :type="props.type"
    :autocomplete="props.autocomplete"
    :inputmode="props.inputmode"
    :spellcheck="props.spellcheck"
    :autocapitalize="props.autocapitalize"
    :aria-invalid="props.invalid ? 'true' : undefined"
    :aria-describedby="props.describedby"
  />
</template>
