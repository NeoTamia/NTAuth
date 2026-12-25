<script setup lang="ts">
  import { cn } from "~/lib/utils";

  defineProps<{ class?: string }>();
</script>

<template>
  <svg
    :class="cn('size-4 animate-spin', $props.class)"
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
    focusable="false"
  >
    <circle cx="8" cy="8" r="6.25" stroke="currentColor" stroke-opacity="0.25" stroke-width="1.5" />
    <path d="M14.25 8A6.25 6.25 0 0 0 8 1.75" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
  </svg>
</template>
