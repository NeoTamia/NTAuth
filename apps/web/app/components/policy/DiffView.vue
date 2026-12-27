<script setup lang="ts">
  // Line diff of two pretty-printed documents, with +/- markers so the change does not rely on color.
  import { diffLines } from "~/lib/policy-editor";
  import { cn } from "~/lib/utils";

  const props = defineProps<{ before: string; after: string; beforeLabel: string; afterLabel: string }>();
  const lines = computed(() => diffLines(props.before, props.after));
  const changed = computed(() => lines.value.filter(line => line.type !== "same").length);
</script>

<template>
  <div class="overflow-hidden rounded-lg border border-line">
    <div
      class="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line bg-surface-2 px-3 py-2 text-xs text-ink-muted"
    >
      <span><span class="font-mono text-danger-ink">-</span> {{ beforeLabel }}</span>
      <span><span class="font-mono text-success-ink">+</span> {{ afterLabel }}</span>
      <span class="ml-auto">{{
        changed === 0
          ? "Aucune différence"
          : `${changed} ligne${changed > 1 ? "s" : ""} modifiée${changed > 1 ? "s" : ""}`
      }}</span>
    </div>
    <pre
      class="max-h-96 overflow-auto bg-surface py-2 font-mono text-xs leading-5"
      :aria-label="`Différences entre ${beforeLabel} et ${afterLabel}`"
    ><code><span
      v-for="(line, index) in lines"
      :key="index"
      :class="cn('block px-3 whitespace-pre', line.type === 'add' && 'bg-success-soft text-success-ink', line.type === 'remove' && 'bg-danger-soft text-danger-ink', line.type === 'same' && 'text-ink-muted')"
    ><span class="mr-2 select-none" aria-hidden="true">{{ line.type === "add" ? "+" : line.type === "remove" ? "-" : " " }}</span><span class="sr-only">{{ line.type === "add" ? "Ajouté : " : line.type === "remove" ? "Retiré : " : "" }}</span>{{ line.text }}</span></code></pre>
  </div>
</template>
