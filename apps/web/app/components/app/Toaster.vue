<script setup lang="ts">
  import { CircleAlert, CircleCheck, Info, X } from "@lucide/vue";

  const { toasts, dismiss } = useToast();
  const icons = { success: CircleCheck, info: Info, danger: CircleAlert };
</script>

<template>
  <div
    class="pointer-events-none fixed inset-x-0 bottom-0 z-[60] flex flex-col items-center gap-2 p-4 sm:items-end"
    role="status"
    aria-live="polite"
  >
    <div
      v-for="toast in toasts"
      :key="toast.id"
      class="pointer-events-auto flex w-full max-w-sm items-start gap-3 rounded-lg border border-line bg-surface px-3.5 py-3 text-sm text-ink shadow-raised [animation:ntauth-enter_200ms_var(--ease-out)]"
    >
      <component
        :is="icons[toast.tone]"
        :class="[
          'mt-0.5 size-4 shrink-0',
          toast.tone === 'success' ? 'text-success-ink' : toast.tone === 'danger' ? 'text-danger-ink' : 'text-info-ink',
        ]"
        aria-hidden="true"
      />
      <p class="min-w-0 flex-1 leading-5">{{ toast.message }}</p>
      <button
        type="button"
        class="-m-1 rounded p-1 text-ink-subtle hover:text-ink"
        aria-label="Fermer la notification"
        @click="dismiss(toast.id)"
      >
        <X class="size-3.5" aria-hidden="true" />
      </button>
    </div>
  </div>
</template>
