<script setup lang="ts">
  const { choice } = useTheme();
  useHead({
    htmlAttrs: { "data-theme": computed(() => (choice.value === "system" ? undefined : choice.value)) },
    titleTemplate: title => (title ? `${title} · NTAuth` : "NTAuth"),
    meta: [{ name: "color-scheme", content: "light dark" }],
  });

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
  <AppToaster />
</template>
