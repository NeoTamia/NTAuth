<script setup lang="ts">
  // "Mode administrateur : 9 min" while the session is elevated (spec 5.3).
  import { ShieldCheck } from "@lucide/vue";

  const { me } = useMe();
  const stepUp = useStepUp();
  const now = ref(Date.now());
  let timer: ReturnType<typeof setInterval> | undefined;
  onMounted(() => {
    now.value = Date.now();
    timer = setInterval(() => (now.value = Date.now()), 10_000);
  });
  onBeforeUnmount(() => clearInterval(timer));

  const until = computed(() => {
    const candidates = [stepUp.elevatedUntil.value, me.value?.mfa.elevatedUntil]
      .filter(Boolean)
      .map(value => new Date(value as string | Date).getTime());
    return candidates.length ? Math.max(...candidates) : 0;
  });
  const minutes = computed(() => Math.ceil((until.value - now.value) / 60_000));
</script>

<template>
  <span
    v-if="minutes > 0"
    class="inline-flex h-7 items-center gap-1.5 rounded-full bg-accent-soft px-2.5 text-xs font-medium text-accent-ink tabular-nums"
    data-testid="elevation-badge"
  >
    <ShieldCheck class="size-3.5" aria-hidden="true" />
    Mode administrateur : {{ minutes }} min
  </span>
</template>
