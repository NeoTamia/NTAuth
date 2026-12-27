<script setup lang="ts">
  // Six-digit TOTP field: one native input (screen readers, password managers and SMS/OTP autofill
  // work unchanged), digits only, paste accepted, `complete` emitted at the sixth digit.
  import { cn } from "~/lib/utils";

  const props = defineProps<{
    id: string;
    invalid?: boolean;
    disabled?: boolean;
    describedby?: string;
    autofocus?: boolean;
  }>();
  const emit = defineEmits<{ complete: [code: string] }>();
  const model = defineModel<string>({ default: "" });
  const input = ref<HTMLInputElement>();

  function onInput(event: Event) {
    const target = event.target as HTMLInputElement;
    const digits = target.value.replace(/\D/g, "").slice(0, 6);
    target.value = digits;
    model.value = digits;
    if (digits.length === 6) emit("complete", digits);
  }

  onMounted(() => {
    if (props.autofocus) input.value?.focus();
  });
  defineExpose({ focus: () => input.value?.focus(), select: () => input.value?.select() });
</script>

<template>
  <input
    :id="id"
    ref="input"
    :value="model"
    type="text"
    inputmode="numeric"
    autocomplete="one-time-code"
    pattern="[0-9]{6}"
    maxlength="8"
    :disabled="disabled"
    :aria-invalid="invalid ? 'true' : undefined"
    :aria-describedby="describedby"
    placeholder="000000"
    :class="
      cn(
        'h-12 w-full rounded-lg border border-line-strong bg-surface px-4 text-center font-mono text-xl tracking-[0.5em] text-ink tabular-nums',
        'transition-[border-color,box-shadow] duration-150 placeholder:text-ink-subtle/50',
        'focus:border-accent focus:ring-3 focus:ring-accent/20 focus:outline-none',
        'disabled:bg-surface-2 aria-invalid:border-danger'
      )
    "
    @input="onInput"
  />
</template>
