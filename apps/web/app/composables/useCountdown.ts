// Remaining wait of a 429 (RATE_LIMITED, MFA_LOCKED): `start(seconds)` then read `remaining`.
export function useCountdown() {
  const remaining = ref(0);
  let timer: ReturnType<typeof setInterval> | undefined;

  function stop() {
    clearInterval(timer);
    timer = undefined;
  }

  function start(seconds: number | undefined) {
    stop();
    const until = Date.now() + Math.max(1, seconds ?? 30) * 1000;
    const tick = () => {
      remaining.value = Math.max(0, Math.ceil((until - Date.now()) / 1000));
      if (remaining.value === 0) stop();
    };
    tick();
    if (import.meta.client) timer = setInterval(tick, 250);
  }

  onBeforeUnmount(stop);
  return { remaining, active: computed(() => remaining.value > 0), start, stop };
}

/** "2 min 05 s", "45 s": the wait shown next to a rate-limited form. */
export function formatWait(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest === 0 ? `${minutes} min` : `${minutes} min ${String(rest).padStart(2, "0")} s`;
}
