<script setup lang="ts">
  import type { NavGroup, NavItem } from "~/composables/useNavigation";
  import { cn } from "~/lib/utils";

  defineProps<{ groups: NavGroup[]; isActive: (item: NavItem) => boolean }>();
  const emit = defineEmits<{ navigate: [] }>();
</script>

<template>
  <nav aria-label="Navigation principale" class="grid gap-6">
    <div v-for="group in groups" :key="group.label">
      <p class="mb-1.5 px-2.5 text-xs font-medium text-ink-subtle">{{ group.label }}</p>
      <ul class="grid gap-0.5">
        <li v-for="item in group.items" :key="item.to">
          <NuxtLink
            :to="item.to"
            :aria-current="isActive(item) ? 'page' : undefined"
            :class="
              cn(
                'flex h-9 items-center gap-2.5 rounded-lg px-2.5 text-sm transition-colors',
                isActive(item)
                  ? 'bg-surface-3 font-medium text-ink'
                  : 'text-ink-muted hover:bg-surface-2 hover:text-ink'
              )
            "
            @click="emit('navigate')"
          >
            <component
              :is="item.icon"
              :class="cn('size-4 shrink-0', isActive(item) ? 'text-accent-ink' : 'text-ink-subtle')"
              aria-hidden="true"
            />
            <span class="truncate">{{ item.label }}</span>
          </NuxtLink>
        </li>
      </ul>
    </div>
  </nav>
</template>
