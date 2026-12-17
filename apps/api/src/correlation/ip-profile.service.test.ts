import { describe, expect, it } from "bun:test";

import type { Redis } from "ioredis";

import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import type { RedisService } from "../redis/redis.service.js";
import {
  buildIpProfileKey,
  IP_PROFILE_TTL_SECONDS,
  IpProfileService,
  MAX_TIMELINE_ENTRIES,
} from "./ip-profile.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";

function createInMemoryRedisClient() {
  const hashes = new Map<string, Map<string, string>>();
  const sets = new Map<string, Set<string>>();
  const lists = new Map<string, string[]>();
  const expirations = new Map<string, number>();

  const client = {
    multi() {
      const ops: Array<() => unknown> = [];
      const tx = {
        hsetnx(key: string, field: string, value: string) {
          ops.push(() => {
            const hash = hashes.get(key) ?? new Map<string, string>();
            hashes.set(key, hash);
            if (!hash.has(field)) {
              hash.set(field, value);
              return 1;
            }
            return 0;
          });
          return tx;
        },
        hset(key: string, field: string, value: string) {
          ops.push(() => {
            const hash = hashes.get(key) ?? new Map<string, string>();
            hashes.set(key, hash);
            hash.set(field, value);
            return 1;
          });
          return tx;
        },
        hincrby(key: string, field: string, increment: number) {
          ops.push(() => {
            const hash = hashes.get(key) ?? new Map<string, string>();
            hashes.set(key, hash);
            const current = Number.parseInt(hash.get(field) ?? "0", 10);
            const next = current + increment;
            hash.set(field, String(next));
            return next;
          });
          return tx;
        },
        sadd(key: string, ...members: string[]) {
          ops.push(() => {
            const set = sets.get(key) ?? new Set<string>();
            sets.set(key, set);
            let added = 0;
            for (const member of members) {
              if (!set.has(member)) {
                set.add(member);
                added += 1;
              }
            }
            return added;
          });
          return tx;
        },
        lpush(key: string, ...values: string[]) {
          ops.push(() => {
            const list = lists.get(key) ?? [];
            for (const value of values) {
              list.unshift(value);
            }
            lists.set(key, list);
            return list.length;
          });
          return tx;
        },
        ltrim(key: string, start: number, stop: number) {
          ops.push(() => {
            const list = lists.get(key) ?? [];
            lists.set(key, list.slice(start, stop + 1));
            return "OK";
          });
          return tx;
        },
        expire(key: string, ttl: number) {
          ops.push(() => {
            expirations.set(key, ttl);
            return 1;
          });
          return tx;
        },
        hgetall(key: string) {
          ops.push(() => {
            const hash = hashes.get(key);
            return hash ? Object.fromEntries(hash.entries()) : {};
          });
          return tx;
        },
        smembers(key: string) {
          ops.push(() => [...(sets.get(key) ?? [])]);
          return tx;
        },
        lrange(key: string, start: number, stop: number) {
          ops.push(() => {
            const list = lists.get(key) ?? [];
            return list.slice(start, stop + 1);
          });
          return tx;
        },
        exec() {
          return Promise.resolve(ops.map((op) => [null, op()] as [Error | null, unknown]));
        },
      };
      return tx;
    },
  } as unknown as Redis;

  return { client, expirations };
}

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
    httpMethod: null,
    endpoint: null,
    statusCode: null,
    action: null,
    outcome: null,
    severityInitial: "info",
    rawMessage: "sample log",
    rawData: null,
    ...overrides,
  };
}

describe("IpProfileService", () => {
  it("accumulates multi-layer counters, sets, timeline, and 3600s TTL across batches in Redis", async () => {
    const { client, expirations } = createInMemoryRedisClient();
    const redisService = { getClient: () => client } as unknown as RedisService;
    const service = new IpProfileService(redisService);

    const firstProfiles = await service.recordBatchEvents(ORG_ID, HOST_ID, [
      makeEvent({
        timestamp: new Date("2026-12-03T18:08:00.000Z"),
        sourceLayer: "firewall",
        serviceName: "ufw",
        dstPort: 22,
        action: "block",
        outcome: "denied",
        rawMessage: "[UFW BLOCK] SRC=203.0.113.45 DPT=22",
      }),
      makeEvent({
        timestamp: new Date("2026-12-03T18:08:05.000Z"),
        sourceLayer: "nginx",
        serviceName: "nginx",
        httpMethod: "GET",
        endpoint: "/.env",
        statusCode: 404,
        outcome: "failure",
        rawMessage: "GET /.env 404",
      }),
      makeEvent({
        srcIp: null,
        sourceLayer: "custom_app",
        rawMessage: "Background cron tick without IP",
      }),
    ]);

    expect(firstProfiles.size).toBe(1);

    const secondProfiles = await service.recordBatchEvents(ORG_ID, HOST_ID, [
      makeEvent({
        timestamp: new Date("2026-12-03T18:09:30.000Z"),
        sourceLayer: "linux_auth",
        serviceName: "sshd",
        dstPort: 22,
        username: "root",
        action: "ssh_auth",
        outcome: "failure",
        rawMessage: "Failed password for root from 203.0.113.45",
      }),
      makeEvent({
        timestamp: new Date("2026-12-03T18:09:35.000Z"),
        sourceLayer: "custom_app",
        serviceName: "auth-api",
        statusCode: 500,
        outcome: "failure",
        severityInitial: "high",
        rawMessage: "Unhandled exception during token verify",
      }),
    ]);

    const profile = secondProfiles.get("203.0.113.45");
    expect(profile).toBeDefined();
    expect(profile?.firstSeenAt).toBe("2026-12-03T18:08:00.000Z");
    expect(profile?.lastSeenAt).toBe("2026-12-03T18:09:35.000Z");
    expect(profile?.totalEvents).toBe(4);
    expect(profile?.counters).toEqual({
      firewallBlocks: 1,
      http4xx: 1,
      http5xx: 1,
      authFailures: 1,
      authSuccesses: 0,
      appErrors: 1,
    });
    expect(profile?.layersTouched).toEqual(["firewall", "nginx", "custom_app", "linux_auth"]);
    expect(profile?.targetedPorts).toEqual([22]);
    expect(profile?.targetedPaths).toEqual(["/.env"]);
    expect(profile?.targetedUsernames).toEqual(["root"]);
    expect(profile?.targetedHosts).toEqual([HOST_ID]);
    expect(profile?.timeline).toHaveLength(4);
    expect(profile?.timeline[0]?.timestamp).toBe("2026-12-03T18:09:35.000Z");

    const baseKey = buildIpProfileKey(ORG_ID, "203.0.113.45");
    expect(expirations.get(baseKey)).toBe(IP_PROFILE_TTL_SECONDS);
    expect(expirations.get(`${baseKey}:layers`)).toBe(IP_PROFILE_TTL_SECONDS);
    expect(expirations.get(`${baseKey}:timeline`)).toBe(IP_PROFILE_TTL_SECONDS);

    const fetched = await service.getProfile(ORG_ID, "203.0.113.45");
    expect(fetched).toEqual(profile ?? null);
    expect(await service.getProfile(ORG_ID, "198.51.100.99")).toBeNull();
  });

  it("counts successful logins separately from failures and accumulates them in Redis", async () => {
    const { client } = createInMemoryRedisClient();
    const service = new IpProfileService({ getClient: () => client } as unknown as RedisService);

    await service.recordBatchEvents(ORG_ID, HOST_ID, [
      makeEvent({ sourceLayer: "linux_auth", action: "ssh_login", outcome: "failure" }),
      makeEvent({ sourceLayer: "linux_auth", action: "ssh_login", outcome: "success" }),
      makeEvent({ sourceLayer: "linux_auth", action: "sudo_exec", outcome: "success" }),
    ]);
    const profiles = await service.recordBatchEvents(ORG_ID, HOST_ID, [
      makeEvent({ sourceLayer: "linux_auth", action: "win_logon", outcome: "success" }),
      makeEvent({ sourceLayer: "linux_auth", action: "win_priv_logon", outcome: "success" }),
    ]);

    expect(profiles.get("203.0.113.45")?.counters).toMatchObject({
      authFailures: 1,
      authSuccesses: 2,
    });
  });

  it("bounds timeline to MAX_TIMELINE_ENTRIES and fails open when Redis is unconfigured or errors", async () => {
    const unconfiguredRedis = { getClient: () => null } as unknown as RedisService;
    const service = new IpProfileService(unconfiguredRedis);

    const manyEvents = Array.from({ length: MAX_TIMELINE_ENTRIES + 10 }, (_, index) =>
      makeEvent({
        timestamp: new Date(Date.UTC(2026, 11, 3, 18, 0, index)),
        rawMessage: `Event #${index}`,
      }),
    );

    const profiles = await service.recordBatchEvents(ORG_ID, HOST_ID, manyEvents);
    const profile = profiles.get("203.0.113.45");
    expect(profile?.totalEvents).toBe(MAX_TIMELINE_ENTRIES + 10);
    expect(profile?.timeline).toHaveLength(MAX_TIMELINE_ENTRIES);
    expect(profile?.timeline[0]?.summary).toBe(`Event #${MAX_TIMELINE_ENTRIES + 9}`);
    expect(await service.getProfile(ORG_ID, "203.0.113.45")).toBeNull();

    const failingClient = {
      multi() {
        return {
          hsetnx() {
            return this;
          },
          hset() {
            return this;
          },
          hincrby() {
            return this;
          },
          sadd() {
            return this;
          },
          lpush() {
            return this;
          },
          ltrim() {
            return this;
          },
          expire() {
            return this;
          },
          hgetall() {
            return this;
          },
          smembers() {
            return this;
          },
          lrange() {
            return this;
          },
          exec() {
            return Promise.reject(new Error("ECONNRESET"));
          },
        };
      },
    } as unknown as Redis;

    const failingService = new IpProfileService({
      getClient: () => failingClient,
    } as unknown as RedisService);

    const fallbackProfiles = await failingService.recordBatchEvents(ORG_ID, HOST_ID, [
      makeEvent({ sourceLayer: "linux_auth", outcome: "failure", username: "admin" }),
    ]);
    expect(fallbackProfiles.get("203.0.113.45")?.counters.authFailures).toBe(1);
  });

  it("clears all ip_profile:* keys for a single organization across SCAN pages and fails open on Redis errors", async () => {
    const otherOrgId = "99999999-9999-4999-8999-999999999999";
    const storedKeys = new Set<string>([
      `${buildIpProfileKey(ORG_ID, "203.0.113.45")}`,
      `${buildIpProfileKey(ORG_ID, "203.0.113.45")}:layers`,
      `${buildIpProfileKey(ORG_ID, "198.51.100.7")}:timeline`,
      `${buildIpProfileKey(otherOrgId, "203.0.113.45")}`,
    ]);
    const scanPatterns: string[] = [];

    const scanPages: Array<[string, string[]]> = [
      [
        "42",
        [
          `${buildIpProfileKey(ORG_ID, "203.0.113.45")}`,
          `${buildIpProfileKey(ORG_ID, "203.0.113.45")}:layers`,
        ],
      ],
      ["0", [`${buildIpProfileKey(ORG_ID, "198.51.100.7")}:timeline`]],
    ];
    let pageIndex = 0;

    const scanClient = {
      scan(_cursor: string, _match: string, pattern: string) {
        scanPatterns.push(pattern);
        const page = scanPages[pageIndex] ?? ["0", []];
        pageIndex += 1;
        return Promise.resolve(page);
      },
      del(...keys: string[]) {
        let deleted = 0;
        for (const key of keys) {
          if (storedKeys.delete(key)) {
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    } as unknown as Redis;

    const service = new IpProfileService({
      getClient: () => scanClient,
    } as unknown as RedisService);
    const deletedCount = await service.clearOrganizationProfiles(ORG_ID);

    expect(deletedCount).toBe(3);
    expect(scanPatterns).toEqual([`ip_profile:${ORG_ID}:*`, `ip_profile:${ORG_ID}:*`]);
    expect([...storedKeys]).toEqual([buildIpProfileKey(otherOrgId, "203.0.113.45")]);

    const unconfiguredService = new IpProfileService({
      getClient: () => null,
    } as unknown as RedisService);
    expect(await unconfiguredService.clearOrganizationProfiles(ORG_ID)).toBe(0);

    const errorService = new IpProfileService({
      getClient: () =>
        ({
          scan: () => Promise.reject(new Error("ECONNRESET")),
        }) as unknown as Redis,
    } as unknown as RedisService);
    expect(await errorService.clearOrganizationProfiles(ORG_ID)).toBe(0);
  });
});
