<script setup lang="ts">
  // Relative date with the exact date in a tooltip and in the datetime attribute (spec 5.1).
  import { formatDateTime, formatExactDateTime, formatRelative, type DateInput } from "~/lib/format";

  const props = defineProps<{ value: DateInput; mode?: "relative" | "absolute" }>();
  const now = ref(Date.now());
  let timer: ReturnType<typeof setInterval> | undefined;
  onMounted(() => {
    now.value = Date.now();
    timer = setInterval(() => (now.value = Date.now()), 30_000);
  });
  onBeforeUnmount(() => clearInterval(timer));
  const date = computed(() => new Date(props.value));
  const text = computed(() =>
    props.mode === "absolute" ? formatDateTime(date.value) : formatRelative(date.value, now.value)
  );
</script>

<template>
  <UiTooltip :text="formatExactDateTime(date)">
    <time :datetime="date.toISOString()" tabindex="0" class="rounded-sm whitespace-nowrap tabular-nums">{{
      text
    }}</time>
  </UiTooltip>
</template>
