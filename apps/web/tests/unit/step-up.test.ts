// Spec 5.7: step-up dialog (6 digits, paste, automatic submission, wrong code, lock countdown).
import { afterEach, describe, expect, test, vi } from "vitest";
import { mountSuspended } from "@nuxt/test-utils/runtime";
import StepUpDialog from "~/components/StepUpDialog.vue";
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
