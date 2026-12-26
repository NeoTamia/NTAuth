<script setup lang="ts">
  // The relying party the person is about to use: name, host and icon (spec 5.2). Icons from
  // another origin are not loaded (CSP img-src 'self', no third-party request on these pages).
  import type { PublicOAuthClient } from "@neotamia/ntauth-contracts";

  const props = defineProps<{ client: PublicOAuthClient; size?: "sm" | "lg" }>();
  const host = computed(() => {
    if (!props.client.uri) return undefined;
    try {
      return new URL(props.client.uri).host;
    } catch {
      return undefined;
    }
  });
  const icon = computed(() =>
    props.client.icon && (props.client.icon.startsWith("/") || props.client.icon.startsWith("data:image/"))
      ? props.client.icon
      : undefined
  );
</script>

<template>
  <div class="flex items-center gap-3">
    <img
      v-if="icon"
      :src="icon"
      alt=""
      :class="size === 'lg' ? 'size-12 rounded-xl' : 'size-10 rounded-lg'"
      class="shrink-0 border border-line bg-surface object-cover"
    />
    <span
      v-else
      :class="size === 'lg' ? 'size-12 rounded-xl text-lg' : 'size-10 rounded-lg text-base'"
      class="flex shrink-0 items-center justify-center border border-line bg-surface-2 font-semibold text-ink"
      aria-hidden="true"
      >{{ client.name.slice(0, 1).toUpperCase() }}</span
    >
    <div class="min-w-0">
      <p class="truncate text-[0.9375rem] font-semibold text-ink">{{ client.name }}</p>
      <p v-if="host" class="truncate text-sm text-ink-muted">{{ host }}</p>
    </div>
  </div>
</template>
