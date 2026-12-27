// Pages that receive a token in the URL fragment read it, then remove it from the address bar
// (history.replaceState) before any API call (spec 5.1). The fragment never reaches the server.
export function useFragmentToken() {
  const token = ref<string | null>(null);
  const ready = ref(false);
  onMounted(() => {
    const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
    const value = params.get("token");
    token.value = value && /^[A-Za-z0-9_-]{32,128}$/.test(value) ? value : null;
    if (window.location.hash) {
      history.replaceState(history.state, "", window.location.pathname + window.location.search);
    }
    ready.value = true;
  });
  return { token, ready };
}
