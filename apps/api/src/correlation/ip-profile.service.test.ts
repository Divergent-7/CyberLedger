import { describe, expect, it } from "bun:test";

import type { Redis } from "ioredis";

import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import type { RedisService } from "../redis/redis.service.js";
import { scoreProfileHeuristic } from "./fallback-scorer.js";
import {
  bucketExpiresAtMs,
  bucketStartMs,
  EMPTY_BEHAVIOR,
  IP_PROFILE_BUCKET_MS,
  IpProfileReplayStore,
} from "./ip-profile-window.js";
import { buildIpProfileKey, IpProfileService, MAX_TIMELINE_ENTRIES } from "./ip-profile.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";
const IP = "203.0.113.45";
const MINUTE = 60_000;
const T0 = Date.parse("2026-12-03T18:00:00.000Z");

/**
 * Stand-in for a Redis server: implements only the generic semantics of the commands the
 * service issues (hash/zset/list storage, ZADD LT/GT, absolute PEXPIREAT) against a clock the
 * test controls. It knows nothing about profiles, buckets or windows.
 */
function createRedisStandIn(clock: { now: number }) {
  const hashes = new Map<string, Map<string, string>>();
  const zsets = new Map<string, Map<string, number>>();
  const lists = new Map<string, string[]>();
  const expiresAt = new Map<string, number>();
  const stores = [hashes, zsets, lists] as const;

  function purgeExpired() {
    for (const [key, at] of expiresAt) {
      if (at <= clock.now) {
        for (const store of stores) store.delete(key);
        expiresAt.delete(key);
      }
    }
  }
  function getOrCreate<T>(store: Map<string, T>, key: string, create: () => T): T {
    let value = store.get(key);
    if (value === undefined) {
      value = create();
      store.set(key, value);
    }
    return value;
  }
  const allKeys = () => {
    purgeExpired();
    return [...new Set([...hashes.keys(), ...zsets.keys(), ...lists.keys()])];
  };

  const client = {
    multi() {
      const ops: Array<() => unknown> = [];
      const queue = (op: () => unknown) => {
        ops.push(() => {
          purgeExpired();
          return op();
        });
        return tx;
      };
      const tx = {
        hincrby: (key: string, field: string, by: number) =>
          queue(() => {
            const hash = getOrCreate(hashes, key, () => new Map<string, string>());
            const next = Number.parseInt(hash.get(field) ?? "0", 10) + by;
            hash.set(field, String(next));
            return next;
          }),
        hset: (key: string, fields: Record<string, string>) =>
          queue(() => {
            const hash = getOrCreate(hashes, key, () => new Map<string, string>());
            for (const [field, value] of Object.entries(fields)) hash.set(field, value);
            return Object.keys(fields).length;
          }),
        hgetall: (key: string) => queue(() => Object.fromEntries(hashes.get(key)?.entries() ?? [])),
        zadd: (key: string, flag: "LT" | "GT", score: number, member: string) =>
          queue(() => {
            const zset = getOrCreate(zsets, key, () => new Map<string, number>());
            const current = zset.get(member);
            if (
              current === undefined ||
              (flag === "LT" && score < current) ||
              (flag === "GT" && score > current)
            ) {
              zset.set(member, score);
            }
            return current === undefined ? 1 : 0;
          }),
        zrange: (key: string, _start: number, _stop: number, _withScores: "WITHSCORES") =>
          queue(() =>
            [...(zsets.get(key)?.entries() ?? [])]
              .sort((a, b) => a[1] - b[1])
              .flatMap(([member, score]) => [member, String(score)]),
          ),
        lpush: (key: string, ...values: string[]) =>
          queue(() => {
            const list = getOrCreate(lists, key, () => [] as string[]);
            for (const value of values) list.unshift(value);
            return list.length;
          }),
        ltrim: (key: string, start: number, stop: number) =>
          queue(() => {
            lists.set(key, (lists.get(key) ?? []).slice(start, stop + 1));
            return "OK";
          }),
        lrange: (key: string, start: number, stop: number) =>
          queue(() => (lists.get(key) ?? []).slice(start, stop + 1)),
        pexpireat: (key: string, at: number) =>
          queue(() => {
            if (!stores.some((store) => store.has(key))) return 0;
            expiresAt.set(key, at);
            return 1;
          }),
        exec: () => Promise.resolve(ops.map((op) => [null, op()] as [Error | null, unknown])),
      };
      return tx;
    },
    scan(_cursor: string, _match: string, pattern: string) {
      const prefix = pattern.replace(/\*$/, "");
      return Promise.resolve(["0", allKeys().filter((key) => key.startsWith(prefix))]);
    },
    del(...keys: string[]) {
      let deleted = 0;
      for (const key of keys) {
        if (stores.some((store) => store.delete(key))) deleted += 1;
        expiresAt.delete(key);
      }
      return Promise.resolve(deleted);
    },
  } as unknown as Redis;

  return { client, allKeys, expiresAt };
}

function createService(startMs = T0) {
  const clock = { now: startMs };
  const redis = createRedisStandIn(clock);
  const service = new IpProfileService({
    getClient: () => redis.client,
  } as unknown as RedisService);
  const record = (events: NormalizedEventFields[], nowMs: number) => {
    clock.now = nowMs;
    return service.recordBatchEvents(ORG_ID, HOST_ID, events, nowMs);
  };
  const read = (nowMs: number, ip = IP) => {
    clock.now = nowMs;
    return service.getProfile(ORG_ID, ip, nowMs);
  };
  return { clock, redis, service, record, read };
}

function makeEvent(overrides: Partial<NormalizedEventFields>): NormalizedEventFields {
  return {
    timestamp: new Date(T0 + 10 * MINUTE),
    sourceLayer: "nginx",
    serviceName: "nginx",
    srcIp: IP,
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

const at = (minutes: number) => new Date(T0 + minutes * MINUTE);

describe("IpProfileService sliding window", () => {
  it("accumulates multi-layer counters, sets and timeline across batches within the window", async () => {
    const { record, read, redis } = createService();

    await record(
      [
        makeEvent({
          timestamp: at(8),
          sourceLayer: "firewall",
          serviceName: "ufw",
          dstPort: 22,
          action: "block",
          outcome: "denied",
          rawMessage: `[UFW BLOCK] SRC=${IP} DPT=22`,
        }),
        makeEvent({
          timestamp: new Date(T0 + 8 * MINUTE + 5_000),
          endpoint: "/.env",
          statusCode: 404,
          outcome: "failure",
        }),
        makeEvent({ srcIp: null, sourceLayer: "custom_app", rawMessage: "cron tick without IP" }),
      ],
      T0 + 9 * MINUTE,
    );

    const profiles = await record(
      [
        makeEvent({
          timestamp: new Date(T0 + 9 * MINUTE + 30_000),
          sourceLayer: "linux_auth",
          serviceName: "sshd",
          dstPort: 22,
          username: "root",
          action: "ssh_auth",
          outcome: "failure",
        }),
        makeEvent({
          timestamp: at(11),
          sourceLayer: "custom_app",
          serviceName: "auth-api",
          statusCode: 500,
          outcome: "failure",
          severityInitial: "high",
        }),
      ],
      T0 + 12 * MINUTE,
    );

    const profile = profiles.get(IP);
    expect(profile).toEqual({
      organizationId: ORG_ID,
      ip: IP,
      firstSeenAt: at(8).toISOString(),
      lastSeenAt: at(11).toISOString(),
      totalEvents: 4,
      counters: {
        firewallBlocks: 1,
        httpResponses: 2,
        http4xx: 1,
        http5xx: 1,
        authFailures: 1,
        authSuccesses: 0,
        appErrors: 1,
        // The "/.env" request.
        sensitiveProbes: 1,
      },
      behavior: {
        ...EMPTY_BEHAVIOR,
        blockedPorts: 1,
        distinct4xxPaths: 1,
        peak4xxPerBucket: 1,
        loginAttempts: 1,
        loginAttemptsPeakPerMinute: 1,
        loginAttemptUsernames: 1,
      },
      layersTouched: ["firewall", "nginx", "custom_app", "linux_auth"],
      targetedPorts: [22],
      targetedPaths: ["/.env"],
      targetedUsernames: ["root"],
      targetedHosts: [HOST_ID],
      timeline: expect.any(Array) as unknown as [],
    });
    expect(profile?.timeline.map((entry) => entry.timestamp)).toEqual([
      at(11).toISOString(),
      new Date(T0 + 9 * MINUTE + 30_000).toISOString(),
      new Date(T0 + 8 * MINUTE + 5_000).toISOString(),
      at(8).toISOString(),
    ]);

    // Two buckets were touched (18:05 and 18:10), one with a login; every key has an absolute expiry.
    const keys = redis.allKeys();
    expect(keys.every((key) => key.startsWith(`${buildIpProfileKey(ORG_ID, IP)}:w:`))).toBe(true);
    expect(keys).toHaveLength(7);
    const bucket = bucketStartMs(T0 + 8 * MINUTE);
    expect(redis.expiresAt.get(`${buildIpProfileKey(ORG_ID, IP)}:w:${bucket}:c`)).toBe(
      bucketExpiresAtMs(bucket),
    );
    expect(bucketExpiresAtMs(bucket) - (bucket + IP_PROFILE_BUCKET_MS)).toBe(65 * MINUTE);

    expect(await read(T0 + 12 * MINUTE)).toEqual(profile ?? null);
    expect(await read(T0 + 12 * MINUTE, "198.51.100.99")).toBeNull();
  });

  it("does not add up events 70 minutes apart", async () => {
    const { record, read } = createService();
    const failure = (minutes: number) =>
      makeEvent({
        timestamp: at(minutes),
        sourceLayer: "linux_auth",
        username: "root",
        outcome: "failure",
      });

    await record([failure(0), failure(0)], T0);
    const later = await record([failure(70)], T0 + 70 * MINUTE);

    expect(later.get(IP)?.totalEvents).toBe(1);
    expect(later.get(IP)?.counters.authFailures).toBe(1);
    expect(later.get(IP)?.firstSeenAt).toBe(at(70).toISOString());
    expect((await read(T0 + 70 * MINUTE))?.totalEvents).toBe(1);
  });

  it("keeps a steady client that sends every 5 minutes for 3 hours at one hour of events", async () => {
    const { record, read } = createService();
    let last = null;
    for (let minute = 0; minute < 180; minute += 5) {
      const profiles = await record(
        [makeEvent({ timestamp: at(minute), endpoint: "/health", statusCode: 404 })],
        T0 + minute * MINUTE,
      );
      last = profiles.get(IP);
    }

    // 36 events were sent; the window holds the 13 buckets overlapping the last 60 minutes.
    expect(last?.totalEvents).toBe(13);
    expect(last?.counters.http4xx).toBe(13);
    expect(last?.firstSeenAt).toBe(at(115).toISOString());
    expect(last?.lastSeenAt).toBe(at(175).toISOString());
    // 30 minutes after the client stops, only its last 30 minutes remain.
    expect((await read(T0 + 205 * MINUTE))?.totalEvents).toBe(7);
  });

  it("ages sets out with their bucket and lets Redis expire the keys", async () => {
    const { record, read, redis } = createService();
    await record(
      [makeEvent({ timestamp: at(1), endpoint: "/wp-login.php", dstPort: 80, username: "admin" })],
      T0 + 1 * MINUTE,
    );
    await record([makeEvent({ timestamp: at(40), endpoint: "/.git/config" })], T0 + 40 * MINUTE);

    const both = await read(T0 + 50 * MINUTE);
    expect(both?.targetedPaths).toEqual(["/.git/config", "/wp-login.php"]);
    expect(both?.targetedPorts).toEqual([80]);
    expect(both?.targetedUsernames).toEqual(["admin"]);

    // The 18:00 bucket leaves the window at 19:05 …
    const aged = await read(T0 + 66 * MINUTE);
    expect(aged?.targetedPaths).toEqual(["/.git/config"]);
    expect(aged?.targetedPorts).toEqual([]);
    expect(aged?.targetedUsernames).toEqual([]);
    expect(aged?.totalEvents).toBe(1);

    // … and its keys expire at 19:10 (bucket end + 65 min).
    const firstBucket = `${buildIpProfileKey(ORG_ID, IP)}:w:${T0}:`;
    expect(redis.allKeys().some((key) => key.startsWith(firstBucket))).toBe(true);
    await read(T0 + 70 * MINUTE);
    expect(redis.allKeys().some((key) => key.startsWith(firstBucket))).toBe(false);
    expect(await read(T0 + 106 * MINUTE)).toBeNull();
  });

  it("clamps future timestamps to now and keeps stale-only batches out of the live window", async () => {
    const { record, read } = createService();
    const now = T0 + 30 * MINUTE;

    const skewed = await record([makeEvent({ timestamp: at(45) })], now);
    expect(skewed.get(IP)?.lastSeenAt).toBe(new Date(now).toISOString());
    expect(skewed.get(IP)?.timeline[0]?.timestamp).toBe(at(45).toISOString());

    // A backlog upload from 2 hours ago is scored on its own but not stored.
    const backlogIp = "198.51.100.7";
    const backlog = await record(
      [
        makeEvent({ srcIp: backlogIp, timestamp: at(-120), outcome: "failure", action: "login" }),
        makeEvent({ srcIp: backlogIp, timestamp: at(-119), outcome: "failure", action: "login" }),
      ],
      now,
    );
    expect(backlog.get(backlogIp)?.counters.authFailures).toBe(2);
    expect(backlog.get(backlogIp)?.lastSeenAt).toBe(at(-119).toISOString());
    expect(await read(now, backlogIp)).toBeNull();
  });

  it("counts successful logins separately from failures", async () => {
    const { record } = createService();
    await record(
      [
        makeEvent({ sourceLayer: "linux_auth", action: "ssh_login", outcome: "failure" }),
        makeEvent({ sourceLayer: "linux_auth", action: "ssh_login", outcome: "success" }),
        makeEvent({ sourceLayer: "linux_auth", action: "sudo_exec", outcome: "success" }),
      ],
      T0 + 10 * MINUTE,
    );
    const profiles = await record(
      [
        makeEvent({ sourceLayer: "linux_auth", action: "win_logon", outcome: "success" }),
        makeEvent({ sourceLayer: "linux_auth", action: "win_priv_logon", outcome: "success" }),
      ],
      T0 + 11 * MINUTE,
    );

    expect(profiles.get(IP)?.counters).toMatchObject({ authFailures: 1, authSuccesses: 2 });
  });

  it("counts a sensitive probe that the 50-path cap hides, in Redis and in replay", async () => {
    const { record, read } = createService();
    const replay = new IpProfileReplayStore();
    const scan = Array.from({ length: 50 }, (_, index) =>
      makeEvent({ endpoint: `/a/${String(index).padStart(2, "0")}`, statusCode: 404 }),
    );
    const probe = [makeEvent({ endpoint: "/wp-login.php", statusCode: 404 })];
    const batches: Array<[NormalizedEventFields[], number]> = [
      [scan, T0 + 11 * MINUTE],
      [probe, T0 + 12 * MINUTE],
    ];
    for (const [events, nowMs] of batches) {
      await record(events, nowMs);
      replay.recordBatch(ORG_ID, HOST_ID, events, nowMs);
    }

    const readAt = T0 + 12 * MINUTE;
    for (const profile of [await read(readAt), replay.getProfile(ORG_ID, IP, readAt)]) {
      // "/wp-login.php" sorts after the 50 scanned paths, so the path list drops it ...
      expect(profile?.targetedPaths).not.toContain("/wp-login.php");
      // ... but the per-event counter still sees it.
      expect(profile?.counters.sensitiveProbes).toBe(1);
      if (!profile) throw new Error("expected a profile");
      expect(scoreProfileHeuristic(profile).remediationSteps).toContain(
        "Verify reverse-proxy rules deny access to sensitive paths and dotfiles",
      );
    }
  });

  it("matches the pure replay store exactly for the same batches", async () => {
    const { record, read } = createService();
    const replay = new IpProfileReplayStore();
    const ips = ["203.0.113.45", "198.51.100.7", "2001:db8::1"];
    const layers = ["firewall", "nginx", "custom_app", "linux_auth"] as const;
    const outcomes = ["failure", "success", "denied", null] as const;

    // Deterministic pseudo-random traffic over 3 hours, including late and future events.
    let seed = 42;
    const rand = (n: number) => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed % n;
    };

    for (let minute = 0; minute < 180; minute += 1 + rand(7)) {
      const nowMs = T0 + minute * MINUTE;
      const events = Array.from({ length: 1 + rand(12) }, () =>
        makeEvent({
          srcIp: ips[rand(ips.length)] ?? null,
          timestamp: new Date(nowMs + (rand(90) - 75) * MINUTE + rand(60) * 1_000),
          sourceLayer: layers[rand(layers.length)],
          dstPort: rand(3) === 0 ? 20 + rand(70) : null,
          endpoint: rand(2) === 0 ? `/p/${rand(80)}` : null,
          username: rand(3) === 0 ? `user${rand(40)}` : null,
          statusCode: rand(2) === 0 ? [200, 401, 404, 500][rand(4)] : null,
          action: ["login", "block", "ssh_auth", null][rand(4)],
          outcome: outcomes[rand(outcomes.length)],
          rawMessage: `event ${rand(1_000_000)}`,
        }),
      );

      const fromRedis = await record(events, nowMs);
      const fromReplay = replay.recordBatch(ORG_ID, HOST_ID, events, nowMs);
      expect(fromRedis).toEqual(fromReplay);

      for (const ip of ips) {
        const readAt = nowMs + rand(3) * MINUTE;
        expect(await read(readAt, ip)).toEqual(replay.getProfile(ORG_ID, ip, readAt));
      }
    }
  });

  it("bounds the timeline and fails open when Redis is unconfigured or errors", async () => {
    const service = new IpProfileService({ getClient: () => null } as unknown as RedisService);
    const nowMs = T0 + MINUTE;
    const manyEvents = Array.from({ length: MAX_TIMELINE_ENTRIES + 10 }, (_, index) =>
      makeEvent({ timestamp: new Date(T0 + index * 1_000), rawMessage: `Event #${index}` }),
    );

    const profile = (await service.recordBatchEvents(ORG_ID, HOST_ID, manyEvents, nowMs)).get(IP);
    expect(profile?.totalEvents).toBe(MAX_TIMELINE_ENTRIES + 10);
    expect(profile?.timeline).toHaveLength(MAX_TIMELINE_ENTRIES);
    expect(profile?.timeline[0]?.summary).toBe(`Event #${MAX_TIMELINE_ENTRIES + 9}`);
    expect(await service.getProfile(ORG_ID, IP, nowMs)).toBeNull();

    const chain: Record<string, unknown> = {};
    for (const command of ["hincrby", "hset", "zadd", "pexpireat", "lpush", "ltrim"]) {
      chain[command] = () => chain;
    }
    for (const command of ["hgetall", "zrange", "lrange"]) {
      chain[command] = () => chain;
    }
    chain.exec = () => Promise.reject(new Error("ECONNRESET"));
    const failingService = new IpProfileService({
      getClient: () => ({ multi: () => chain }) as unknown as Redis,
    } as unknown as RedisService);

    const fallback = await failingService.recordBatchEvents(
      ORG_ID,
      HOST_ID,
      [makeEvent({ sourceLayer: "linux_auth", outcome: "failure", username: "admin" })],
      nowMs,
    );
    expect(fallback.get(IP)?.counters.authFailures).toBe(1);
    expect(await failingService.getProfile(ORG_ID, IP, nowMs)).toBeNull();
  });

  it("clears every bucket key for one organization only and fails open on Redis errors", async () => {
    const { record, redis, service } = createService();
    const otherOrgId = "99999999-9999-4999-8999-999999999999";
    await record(
      [makeEvent({ timestamp: at(1) }), makeEvent({ timestamp: at(7) })],
      T0 + 8 * MINUTE,
    );
    await service.recordBatchEvents(
      otherOrgId,
      HOST_ID,
      [makeEvent({ timestamp: at(1) })],
      T0 + 8 * MINUTE,
    );

    const orgKeys = redis.allKeys().filter((key) => key.startsWith(`ip_profile:${ORG_ID}:`));
    expect(orgKeys.length).toBeGreaterThan(0);
    expect(await service.clearOrganizationProfiles(ORG_ID)).toBe(orgKeys.length);
    expect(redis.allKeys().every((key) => key.startsWith(`ip_profile:${otherOrgId}:`))).toBe(true);
    expect(redis.allKeys().length).toBeGreaterThan(0);

    const unconfigured = new IpProfileService({ getClient: () => null } as unknown as RedisService);
    expect(await unconfigured.clearOrganizationProfiles(ORG_ID)).toBe(0);

    const erroring = new IpProfileService({
      getClient: () =>
        ({ scan: () => Promise.reject(new Error("ECONNRESET")) }) as unknown as Redis,
    } as unknown as RedisService);
    expect(await erroring.clearOrganizationProfiles(ORG_ID)).toBe(0);
  });
});
