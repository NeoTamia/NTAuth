// Spec 5.7: step-up dialog (6 digits, paste, automatic submission, wrong code, lock countdown).
import { afterEach, describe, expect, test, vi } from "vitest";
import { mountSuspended } from "@nuxt/test-utils/runtime";
import StepUpDialog from "~/components/StepUpDialog.vue";
import ElevationBadge from "~/components/app/ElevationBadge.vue";
import { inNuxt, useFakeFetch } from "./helpers";

async function openDialog() {
  const env = useFakeFetch({ autoSessionUserId: "u-camille" });
  const wrapper = await mountSuspended(StepUpDialog, { attachTo: document.body });
  const stepUp = inNuxt(() => useStepUp());
  const result = stepUp.request();
  const input = await vi.waitFor(() => {
    const element = document.querySelector<HTMLInputElement>("#step-up-code");
    expect(element).not.toBeNull();
    return element as HTMLInputElement;
  });
  return { env, wrapper, stepUp, result, input };
}

function type(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

describe("StepUpDialog", () => {
  let cleanup: (() => void) | undefined;
  afterEach(() => cleanup?.());

  test("submits at the sixth digit and settles with the elevation end", async () => {
    const { env, wrapper, stepUp, result, input } = await openDialog();
    cleanup = () => {
      wrapper.unmount();
      env.restore();
    };
    type(input, "123456");
    await expect(result).resolves.toBe(true);
    expect(stepUp.elevatedUntil.value).not.toBeNull();
    expect(new Date(stepUp.elevatedUntil.value as string).getTime()).toBeGreaterThan(Date.now());
    expect(env.calls.find(entry => entry.path === "/api/v1/mfa/challenge")?.body).toEqual({ code: "123456" });
  });

  test("normalizes a pasted code with spaces", async () => {
    const { env, wrapper, result, input } = await openDialog();
    cleanup = () => {
      wrapper.unmount();
      env.restore();
    };
    type(input, "12 34 56");
    expect(input.value).toBe("123456");
    await expect(result).resolves.toBe(true);
  });

  test("a wrong code shows the error and keeps the dialog open", async () => {
    const { env, wrapper, stepUp, input } = await openDialog();
    cleanup = () => {
      stepUp.settle(false);
      wrapper.unmount();
      env.restore();
    };
    type(input, "000000");
    await vi.waitFor(() => expect(document.body.textContent).toContain("Code incorrect."));
    expect(stepUp.open.value).toBe(true);
  });

  test("a locked MFA shows the remaining wait", async () => {
    const { env, wrapper, stepUp, input } = await openDialog();
    cleanup = () => {
      stepUp.settle(false);
      wrapper.unmount();
      env.restore();
    };
    type(input, "999999");
    await vi.waitFor(() => expect(document.body.textContent).toMatch(/Nouvel essai possible dans 1 min (30|29) s/));
    expect(document.body.textContent).toContain("Trop de codes incorrects.");
  });
});

describe("ElevationBadge", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  test("shows 10 min right after the elevation, however long the badge was mounted before", async () => {
    useFakeFetch({ autoSessionUserId: "u-camille" });
    const stepUp = inNuxt(() => useStepUp());
    // Shared Nuxt state: the dialog tests above left an elevation behind.
    stepUp.elevatedUntil.value = null;
    const mountedAt = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(mountedAt);
    const wrapper = await mountSuspended(ElevationBadge);
    expect(wrapper.text()).toBe("");

    // The elevation lands 9 s after mounting, before the badge's next 10 s tick.
    const elevatedAt = mountedAt + 9_000;
    clock.mockReturnValue(elevatedAt);
    stepUp.settle(true, new Date(elevatedAt + 10 * 60_000));
    await nextTick();
    expect(wrapper.text()).toContain("Mode administrateur : 10 min");
    wrapper.unmount();
  });
});
