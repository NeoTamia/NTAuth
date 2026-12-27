<script setup lang="ts">
  import { cn } from "~/lib/utils";

  defineProps<{ class?: string }>();
</script>

<template>
  <div
    :class="cn('rounded-md bg-surface-3 [animation:ntauth-shimmer_900ms_ease-in-out_infinite_alternate]', $props.class)"
    aria-hidden="true"
  />
</template>
