<script setup lang="ts">
  import { Primitive, type PrimitiveProps } from "reka-ui";
  import { computed, type HTMLAttributes } from "vue";
  import { cn } from "~/lib/utils";

  interface Props extends PrimitiveProps {
    class?: HTMLAttributes["class"];
    variant?: "primary" | "secondary" | "ghost" | "danger" | "danger-soft" | "link";
    size?: "sm" | "md" | "lg" | "icon" | "icon-sm";
    /** Shows a spinner, keeps the label for screen readers and blocks double submissions. */
    loading?: boolean;
    disabled?: boolean;
  }

  const props = withDefaults(defineProps<Props>(), {
    as: "button",
    variant: "primary",
    size: "md",
    loading: false,
    disabled: false,
  });

  const classes = computed(() =>
    cn(
      "relative inline-flex shrink-0 select-none items-center justify-center gap-2 whitespace-nowrap rounded-lg font-medium",
      "transition-[background-color,color,border-color,transform] duration-150 ease-(--ease-out)",
      "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
      "active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50 aria-disabled:pointer-events-none aria-disabled:opacity-50",
      "[&_svg]:size-4 [&_svg]:shrink-0",
      props.size === "sm" && "h-8 px-3 text-sm",
      props.size === "md" && "h-10 px-4 text-sm",
      props.size === "lg" && "h-11 px-5 text-[0.9375rem]",
      props.size === "icon" && "size-10",
      props.size === "icon-sm" && "size-8",
      props.variant === "primary" && "bg-accent text-on-accent hover:bg-accent-hover",
      props.variant === "secondary" && "border border-line-strong bg-surface text-ink hover:bg-surface-2",
      props.variant === "ghost" && "text-ink-muted hover:bg-surface-2 hover:text-ink",
      props.variant === "danger" && "bg-danger text-on-accent hover:bg-danger-hover",
      props.variant === "danger-soft" && "text-danger-ink hover:bg-danger-soft",
      props.variant === "link" &&
        "h-auto rounded-sm px-0 text-accent-ink underline decoration-1 hover:decoration-2 active:scale-100",
      props.class
    )
  );
</script>

<template>
  <!-- asChild: the child element (a link) takes the button styles; it must stay the only child. -->
  <Primitive v-if="asChild" as-child :class="classes"><slot /></Primitive>
  <Primitive
    v-else
    :as="as"
    :class="classes"
    :disabled="as === 'button' ? disabled || loading : undefined"
    :aria-disabled="as !== 'button' && disabled ? 'true' : undefined"
    :aria-busy="loading ? 'true' : undefined"
  >
    <span v-if="loading" class="absolute inset-0 flex items-center justify-center" aria-hidden="true">
      <UiSpinner />
    </span>
    <span :class="cn('inline-flex items-center gap-2', loading && 'invisible')"><slot /></span>
  </Primitive>
</template>
