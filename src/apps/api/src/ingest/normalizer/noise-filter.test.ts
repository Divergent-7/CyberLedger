import { describe, expect, it } from "bun:test";

import { shouldDropNormalizedLog } from "./noise-filter.js";
import type { NormalizedEventFields } from "./parsers.js";

function makeEvent(overrides: Partial<NormalizedEventFields>): NormalizedEventFields {
  return {
    timestamp: new Date("2026-12-03T18:10:00.000Z"),
    sourceLayer: "nginx",
    serviceName: "nginx",
    srcIp: "203.0.113.45",
    srcPort: null,
    dstIp: null,
    dstPort: null,
    username: null,
    httpMethod: "GET",
    endpoint: "/api/orders",
    statusCode: 200,
    action: "http_request",
    outcome: "success",
    severityInitial: "info",
    rawMessage: null,
    rawData: null,
    ...overrides,
  };
}

describe("shouldDropNormalizedLog", () => {
  it("drops benign health checks, static assets, and debug/trace app logs by default", () => {
    const defaultConfig = { enabled: true, rules: {} };

    expect(shouldDropNormalizedLog(makeEvent({ endpoint: "/health" }), defaultConfig)).toBe(true);
    expect(
      shouldDropNormalizedLog(makeEvent({ endpoint: "/assets/app.js?v=1234" }), defaultConfig),
    ).toBe(true);
    expect(shouldDropNormalizedLog(makeEvent({ endpoint: "/img/logo.PNG" }), defaultConfig)).toBe(
      true,
    );
    expect(
      shouldDropNormalizedLog(
        makeEvent({ sourceLayer: "custom_app", endpoint: null, severityInitial: "debug" }),
        defaultConfig,
      ),
    ).toBe(true);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ sourceLayer: "custom_app", endpoint: "/api/orders", severityInitial: "info" }),
        defaultConfig,
      ),
    ).toBe(false);
  });

  it("never drops 4xx/5xx responses, firewall events, or linux_auth events", () => {
    const defaultConfig = { enabled: true, rules: {} };

    expect(
      shouldDropNormalizedLog(
        makeEvent({ endpoint: "/favicon.ico", statusCode: 404 }),
        defaultConfig,
      ),
    ).toBe(false);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ endpoint: "/assets/app.js", statusCode: 403 }),
        defaultConfig,
      ),
    ).toBe(false);
    expect(
      shouldDropNormalizedLog(makeEvent({ endpoint: "/health", statusCode: 500 }), defaultConfig),
    ).toBe(false);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ sourceLayer: "firewall", endpoint: null, severityInitial: "debug" }),
        defaultConfig,
      ),
    ).toBe(false);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ sourceLayer: "linux_auth", endpoint: null, severityInitial: "trace" }),
        defaultConfig,
      ),
    ).toBe(false);
  });

  it("respects noiseFilterEnabled=false and custom per-org rules", () => {
    expect(
      shouldDropNormalizedLog(makeEvent({ endpoint: "/health" }), { enabled: false, rules: {} }),
    ).toBe(false);

    const customConfig = {
      enabled: true,
      rules: {
        ignorePaths: ["/internal/*"],
        ignoreExtensions: [".txt"],
        dropLevels: ["info"],
      },
    };

    expect(
      shouldDropNormalizedLog(makeEvent({ endpoint: "/internal/metrics" }), customConfig),
    ).toBe(true);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ endpoint: "/health", severityInitial: "medium" }),
        customConfig,
      ),
    ).toBe(false);
    expect(
      shouldDropNormalizedLog(
        makeEvent({ endpoint: "/robots.txt", severityInitial: "medium" }),
        customConfig,
      ),
    ).toBe(true);
  });
});
