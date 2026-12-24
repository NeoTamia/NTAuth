import { describe, expect, test } from "vitest";
import { mountSuspended } from "@nuxt/test-utils/runtime";
import IndexPage from "~/pages/index.vue";

describe("home page", () => {
  test("names the product", async () => {
    const wrapper = await mountSuspended(IndexPage);
    expect(wrapper.text()).toContain("NTAuth");
  });
});
