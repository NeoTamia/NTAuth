<script setup lang="ts">
  // Marks the end of hydration: browser tests wait for it before typing into forms.
  onMounted(() => {
    document.documentElement.dataset.hydrated = "true";
  });
</script>

<template>
  <NuxtRouteAnnouncer />
  <NuxtLayout>
    <NuxtPage />
  </NuxtLayout>
  <StepUpDialog />
</template>
