import { describe, expect, it } from "bun:test";

import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { EMPTY_BEHAVIOR, IpProfileReplayStore } from "./ip-profile-window.js";
import type { IpProfile } from "./ip-profile.types.js";
import { buildFeatureRow, FEATURE_NAMES, featureVector } from "./profile-features.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const T0 = Date.parse("2026-12-19T10:00:00.000Z");
const MINUTE = 60_000;

function event(minute: number, overrides: Partial<NormalizedEventFields>): NormalizedEventFields {
  return {
    timestamp: new Date(T0 + minute * MINUTE),
    sourceLayer: "nginx",
    serviceName: "nginx",
    srcIp: "192.168.56.101",
    srcPort: null,
    dstIp: null,
    dstPort: 80,
    username: null,
    httpMethod: "GET",
    endpoint: "/",
    statusCode: 200,
    action: "http_request",
    outcome: "success",
    severityInitial: "info",
    rawMessage: "GET / 200",
    rawData: null,
    ...overrides,
  };
}

describe("profile features", () => {
  it("keeps the features.json column order stable (append only)", () => {
    expect([...FEATURE_NAMES]).toEqual([
      "total_events",
      "minutes_active",
      "events_per_min",
      "firewall_blocks",
      "http_responses",
      "http_4xx",
      "http_5xx",
      "auth_failures",
      "auth_successes",
      "app_errors",
      "error_ratio",
      "distinct_layers",
      "distinct_ports",
      "distinct_paths",
      "distinct_usernames",
      "distinct_hosts",
      "sensitive_probes",
      "blocked_ports",
      "distinct_4xx_paths",
      "peak_4xx_5m",
      "login_attempts",
      "login_attempts_peak_1m",
      "fast_login_attempts",
      "login_attempt_usernames",
      "login_failure_streak_minutes",
    ]);
    expect(FEATURE_NAMES).not.toContain("ip");
    expect(FEATURE_NAMES).not.toContain("ts");
  });

  it("builds every feature from a profile produced by the production window code", () => {
    const store = new IpProfileReplayStore();
    const events = [
      event(0, { endpoint: "/", statusCode: 200 }),
      event(2, { endpoint: "/.env", statusCode: 404, outcome: "failure" }),
      event(4, { endpoint: "/admin", statusCode: 403, outcome: "failure" }),
      event(5, { endpoint: "/api", statusCode: 500, outcome: "failure" }),
      event(6, {
        sourceLayer: "linux_auth",
        serviceName: "sshd",
        dstPort: 22,
        endpoint: null,
        statusCode: null,
        username: "root",
        action: "ssh_login",
        outcome: "failure",
        rawMessage: "Failed password for root",
      }),
      event(10, {
        sourceLayer: "firewall",
        serviceName: "ufw",
        dstPort: 3306,
        endpoint: null,
        statusCode: null,
        action: "block",
        outcome: "denied",
        rawMessage: "[UFW BLOCK]",
      }),
    ];
    const profile = store
      .recordBatch(ORG_ID, "host-a", events, T0 + 11 * MINUTE)
      .get("192.168.56.101");
    if (!profile) throw new Error("expected a profile");

    const row = buildFeatureRow(profile);
    expect(Object.keys(row)).toEqual([...FEATURE_NAMES]);
    expect(row).toEqual({
      total_events: 6,
      minutes_active: 10,
      events_per_min: 0.6,
      firewall_blocks: 1,
      http_responses: 4,
      http_4xx: 2,
      http_5xx: 1,
      auth_failures: 1,
      auth_successes: 0,
      app_errors: 0,
      error_ratio: 0.75,
      distinct_layers: 3,
      distinct_ports: 3,
      distinct_paths: 4,
      distinct_usernames: 1,
      distinct_hosts: 1,
      sensitive_probes: 1,
      blocked_ports: 1,
      distinct_4xx_paths: 2,
      peak_4xx_5m: 2,
      login_attempts: 1,
      login_attempts_peak_1m: 1,
      fast_login_attempts: 0,
      login_attempt_usernames: 1,
      login_failure_streak_minutes: 0,
    });
    expect(featureVector(row)).toEqual([
      6, 10, 0.6, 1, 4, 2, 1, 1, 0, 0, 0.75, 3, 3, 4, 1, 1, 1, 1, 2, 2, 1, 1, 0, 1, 0,
    ]);
  });

  it("clamps minutes_active to one minute and leaves error_ratio at 0 without HTTP traffic", () => {
    const profile: IpProfile = {
      organizationId: ORG_ID,
      ip: "192.168.56.101",
      firstSeenAt: "2026-12-19T10:00:00.000Z",
      lastSeenAt: "2026-12-19T10:00:20.000Z",
      totalEvents: 3,
      counters: {
        firewallBlocks: 3,
        httpResponses: 0,
        http4xx: 0,
        http5xx: 0,
        authFailures: 0,
        authSuccesses: 0,
        appErrors: 0,
        sensitiveProbes: 0,
      },
      behavior: EMPTY_BEHAVIOR,
      layersTouched: ["firewall"],
      targetedPorts: [22, 80, 443],
      targetedPaths: [],
      targetedUsernames: [],
      targetedHosts: ["host-a"],
      timeline: [],
    };
    const row = buildFeatureRow(profile);
    expect(row.minutes_active).toBe(1);
    expect(row.events_per_min).toBe(3);
    expect(row.error_ratio).toBe(0);
  });
});
