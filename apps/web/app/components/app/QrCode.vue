<script setup lang="ts">
  // Locally rendered QR code (lib/qr.ts): dark modules on a white plate in both themes, since
  // authenticator apps expect dark-on-light.
  import { encodeQr, qrSvgPath } from "~/lib/qr";

  const props = defineProps<{ value: string; label: string }>();
  const qr = computed(() => qrSvgPath(encodeQr(props.value)));
</script>

<template>
  <svg
    :viewBox="`0 0 ${qr.size} ${qr.size}`"
    role="img"
    :aria-label="label"
    shape-rendering="crispEdges"
    class="size-48 rounded-lg border border-line bg-white sm:size-52"
  >
    <path :d="qr.path" fill="#0b0f14" />
  </svg>
</template>
