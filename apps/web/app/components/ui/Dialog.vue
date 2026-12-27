<script setup lang="ts">
  // Modal built on reka-ui: focus trap, Escape, scroll lock and labelled title. Reserved for tasks
  // that need protected focus (confirmations, secrets shown once, step-up).
  import { X } from "@lucide/vue";
  import {
    DialogClose,
    DialogContent,
    DialogDescription,
    DialogOverlay,
    DialogPortal,
    DialogRoot,
    DialogTitle,
  } from "reka-ui";
  import { cn } from "~/lib/utils";

  const props = withDefaults(
    defineProps<{
      title: string;
      description?: string;
      size?: "sm" | "md" | "lg";
      /** Prevents closing by Escape or outside click (secret shown once until acknowledged). */
      persistent?: boolean;
      closable?: boolean;
    }>(),
    { size: "md", persistent: false, closable: true }
  );
  const open = defineModel<boolean>("open", { default: false });

  function guard(event: Event) {
    if (props.persistent) event.preventDefault();
  }
</script>

<template>
  <DialogRoot v-model:open="open">
    <DialogPortal>
      <DialogOverlay class="fixed inset-0 z-50 bg-[oklch(0.15_0.02_250/0.45)] [animation:ntauth-fade_150ms_ease-out]" />
      <DialogContent
        :class="
          cn(
            'fixed inset-x-0 bottom-0 z-50 max-h-[92dvh] overflow-y-auto rounded-t-2xl border border-line bg-surface p-5 shadow-raised',
            'sm:inset-auto sm:top-1/2 sm:left-1/2 sm:w-[calc(100vw-2rem)] sm:-translate-x-1/2 sm:-translate-y-1/2 sm:rounded-xl sm:p-6',
            '[animation:ntauth-enter_200ms_var(--ease-out)] focus:outline-none',
            props.size === 'sm' && 'sm:max-w-sm',
            props.size === 'md' && 'sm:max-w-md',
            props.size === 'lg' && 'sm:max-w-2xl'
          )
        "
        @escape-key-down="guard"
        @pointer-down-outside="guard"
        @interact-outside="guard"
      >
        <div class="flex items-start justify-between gap-4">
          <div class="min-w-0">
            <DialogTitle class="text-base font-semibold text-ink">{{ title }}</DialogTitle>
            <DialogDescription v-if="description" class="mt-1 text-sm leading-6 text-ink-muted">
              {{ description }}
            </DialogDescription>
            <DialogDescription v-else class="sr-only">{{ title }}</DialogDescription>
          </div>
          <DialogClose v-if="closable && !persistent" as-child>
            <UiButton variant="ghost" size="icon-sm" class="-mt-1 -mr-1.5" aria-label="Fermer">
              <X aria-hidden="true" />
            </UiButton>
          </DialogClose>
        </div>
        <div class="mt-4"><slot /></div>
        <div v-if="$slots.footer" class="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <slot name="footer" />
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
