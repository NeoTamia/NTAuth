// Cursor-paginated list (spec 5.1): filters live in the URL query, "Charger plus" appends the next
// page, and changing a filter starts over. `fetchPage` receives the filters and the cursor.
import type { Page } from "~/lib/api/contract";

export interface CursorListOptions<Filters extends Record<string, string>> {
  key: string;
  /** Filter names and their default value; empty string means "no filter". */
  filters: Filters;
  fetchPage: (filters: Filters, cursor: string | undefined) => Promise<Page<unknown>>;
  /** Debounce of text filters typed by the user, in ms. */
  debounce?: number;
}

export function useCursorList<Item, Filters extends Record<string, string>>(
  options: Omit<CursorListOptions<Filters>, "fetchPage"> & {
    fetchPage: (filters: Filters, cursor: string | undefined) => Promise<Page<Item>>;
  }
) {
  const route = useRoute();
  const router = useRouter();

  function fromQuery(): Filters {
    const result = { ...options.filters };
    for (const name of Object.keys(options.filters) as (keyof Filters)[]) {
      const value = route.query[name as string];
      if (typeof value === "string") result[name] = value as Filters[keyof Filters];
    }
    return result;
  }

  const filters = reactive(fromQuery()) as Filters;
  const items = ref<Item[]>([]) as Ref<Item[]>;
  const nextCursor = ref<string | null>(null);
  const loadingMore = ref(false);
  const moreError = ref<unknown>();

  const state = useAsyncData(
    () => `${options.key}:${JSON.stringify(fromQuery())}`,
    async () => {
      const result = await options.fetchPage(fromQuery(), undefined);
      return result;
    },
    { watch: [() => route.query] }
  );

  // `items` must hold the first page before the server renders: a watcher never runs during server
  // rendering, which would render the empty state there and the table after hydration.
  function sync() {
    items.value = state.data.value?.items ? [...state.data.value.items] : [];
    nextCursor.value = state.data.value?.nextCursor ?? null;
  }
  sync();
  if (import.meta.server) {
    onServerPrefetch(async () => {
      await state;
      sync();
    });
  }
  watch(() => state.data.value, sync);

  let timer: ReturnType<typeof setTimeout> | undefined;
  function pushFilters() {
    const query: Record<string, string> = {};
    for (const [name, value] of Object.entries(filters)) if (value) query[name] = value;
    // Keep unrelated query parameters (tabs, selected item).
    for (const [name, value] of Object.entries(route.query)) {
      if (!(name in options.filters) && typeof value === "string") query[name] = value;
    }
    router.replace({ query });
  }
  watch(
    () => ({ ...filters }),
    () => {
      clearTimeout(timer);
      timer = setTimeout(pushFilters, options.debounce ?? 250);
    }
  );
  onBeforeUnmount(() => clearTimeout(timer));

  async function loadMore() {
    if (!nextCursor.value || loadingMore.value) return;
    loadingMore.value = true;
    moreError.value = undefined;
    try {
      const result = await options.fetchPage(fromQuery(), nextCursor.value);
      items.value = [...items.value, ...result.items];
      nextCursor.value = result.nextCursor;
    } catch (failure) {
      moreError.value = failure;
    } finally {
      loadingMore.value = false;
    }
  }

  function resetFilters() {
    Object.assign(filters, options.filters);
  }

  const filtered = computed(() => Object.entries(filters).some(([name, value]) => value !== options.filters[name]));

  return {
    filters,
    items,
    nextCursor,
    pending: state.pending,
    error: state.error,
    refresh: state.refresh,
    loadMore,
    loadingMore,
    moreError,
    resetFilters,
    filtered,
  };
}

/** Drops empty filters before they reach the query string of an API call. */
export function compactQuery<T extends Record<string, unknown>>(query: T): Partial<T> {
  return Object.fromEntries(
    Object.entries(query).filter(([, value]) => value !== "" && value !== undefined)
  ) as Partial<T>;
}
