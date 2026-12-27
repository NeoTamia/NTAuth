/** Same shape as the runtime clocks: code that measures durations takes `{ now(): Date }`. */
export interface TestClock {
  now(): Date;
  /** Moves time forward (negative values move it back). */
  advance(milliseconds: number): Date;
  set(instant: Date | string): Date;
}

export const SECOND = 1_000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export function createTestClock(start: Date | string = "2026-12-25T10:00:00.000Z"): TestClock {
  let current = new Date(start).getTime();
  if (Number.isNaN(current)) throw new Error("Invalid test clock start");
  return {
    now: () => new Date(current),
    advance(milliseconds) {
      current += milliseconds;
      return new Date(current);
    },
    set(instant) {
      current = new Date(instant).getTime();
      return new Date(current);
    },
  };
}
