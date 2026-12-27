import { describe, expect, test } from "bun:test";
import { MetricsRegistry } from "@/metrics";
import { normalizeRoute } from "@/routes";

describe("metrics registry", () => {
  test("renders counters, gauges and histograms in Prometheus format", () => {
    const metrics = new MetricsRegistry();
    metrics.increment("ntauth_http_requests_total", "Requests", { method: "GET", status_class: "2xx" });
    metrics.increment("ntauth_http_requests_total", "Requests", { status_class: "2xx", method: "GET" });
    metrics.set("ntauth_queue_jobs", "Jobs", { status: "available" }, 3);
    metrics.observe("ntauth_latency_seconds", "Latency", 0.2, { route: "/x" }, [0.1, 0.5]);
    const text = metrics.render();
    expect(text).toContain('ntauth_http_requests_total{method="GET",status_class="2xx"} 2');
    expect(text).toContain('ntauth_queue_jobs{status="available"} 3');
    expect(text).toContain('ntauth_latency_seconds_bucket{le="0.1",route="/x"} 0');
    expect(text).toContain('ntauth_latency_seconds_bucket{le="0.5",route="/x"} 1');
    expect(text).toContain('ntauth_latency_seconds_count{route="/x"} 1');
    expect(metrics.value("ntauth_queue_jobs", { status: "available" })).toBe(3);
  });

  test("rejects invalid names and escapes label values", () => {
    const metrics = new MetricsRegistry();
    expect(() => metrics.increment("bad name", "x")).toThrow();
    metrics.increment("ok_total", "x", { route: 'a"b' });
    expect(metrics.render()).toContain('ok_total{route="a\\"b"} 1');
  });
});

describe("route normalisation", () => {
  test("replaces identifiers and drops query strings", () => {
    expect(normalizeRoute("/api/v1/organizations/89a26784-421d-4ad2-8072-3a926109de8e/members?x=1")).toBe(
      "/api/v1/organizations/:id/members"
    );
    expect(normalizeRoute("/api/v1/users/aZ09aZ09aZ09aZ09aZ09/sessions/revoke")).toBe(
      "/api/v1/users/:id/sessions/revoke"
    );
    expect(normalizeRoute("/api/auth/oauth2/authorize?code=secret")).toBe("/api/auth/oauth2/authorize");
    expect(normalizeRoute("/reports/42")).toBe("/reports/:id");
    expect(normalizeRoute("")).toBe("/");
  });
});
