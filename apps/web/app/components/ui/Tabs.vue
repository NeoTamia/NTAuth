<script setup lang="ts">
  // Tab bar with arrow-key navigation (reka-ui). Panels are named slots: `#panel-<value>`.
  import { TabsContent, TabsList, TabsRoot, TabsTrigger } from "reka-ui";

  defineProps<{ tabs: readonly { value: string; label: string; count?: number }[]; label: string }>();
  const model = defineModel<string>({ required: true });
</script>

<template>
  <TabsRoot v-model="model">
    <TabsList :aria-label="label" class="-mx-1 flex gap-1 overflow-x-auto border-b border-line px-1">
      <TabsTrigger
        v-for="tab in tabs"
        :key="tab.value"
        :value="tab.value"
        class="relative -mb-px inline-flex h-10 items-center gap-1.5 border-b-2 border-transparent px-2.5 text-sm font-medium whitespace-nowrap text-ink-muted transition-colors hover:text-ink focus-visible:outline-offset-[-2px] data-[state=active]:border-accent data-[state=active]:text-ink"
      >
        {{ tab.label }}
        <span v-if="tab.count !== undefined" class="text-xs text-ink-subtle tabular-nums">{{ tab.count }}</span>
      </TabsTrigger>
    </TabsList>
    <TabsContent v-for="tab in tabs" :key="tab.value" :value="tab.value" class="pt-5 focus-visible:outline-none">
      <slot :name="`panel-${tab.value}`" />
    </TabsContent>
  </TabsRoot>
</template>
