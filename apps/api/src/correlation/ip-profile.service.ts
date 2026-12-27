import { Injectable, Logger } from "@nestjs/common";
import type { ChainableCommander } from "ioredis";

import type { TimelineDigestEntry } from "../database/schema.js";
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { RedisService } from "../redis/redis.service.js";
import {
  bucketExpiresAtMs,
  buildBatchOnlyIpProfile,
  buildIpProfileBucketDeltas,
  buildIpProfileFromBuckets,
  EMPTY_COUNTERS,
  groupEventsByIp,
  type IpProfileBucket,
  isLogSourceLayer,
  MAX_TIMELINE_ENTRIES,
  resolveRecordedIpProfile,
  windowBucketStarts,
} from "./ip-profile-window.js";
import type { IpProfile, IpProfileCounters } from "./ip-profile.types.js";
import { type LoginResult, MAX_LOGIN_RESULTS } from "./login-attempts.js";

export {
  IP_PROFILE_BUCKET_MS,
  IP_PROFILE_WINDOW_MS,
  MAX_TIMELINE_ENTRIES,
  MAX_TRACKED_HOSTS,
  MAX_TRACKED_PATHS,
  MAX_TRACKED_PORTS,
  MAX_TRACKED_USERNAMES,
} from "./ip-profile-window.js";

/**
 * Redis layout (one set of keys per org + IP + 5-minute bucket):
 *
 * - `ip_profile:{org}:{ip}:w:{bucketStartMs}:c` HASH: counters (`total_events`, `auth_failures`, …)
 *   plus set members as `layer:{x}`, `port:{n}`, `path:{p}`, `user:{u}`, `host:{h}`, `blocked:{n}`, `4xx:{p}`
 *   fields.
 * - `…:t` ZSET: `first` / `last` seen (ms), maintained with `ZADD LT` / `ZADD GT`.
 * - `…:l` LIST: timeline JSON, newest first, `LTRIM`med to `MAX_TIMELINE_ENTRIES`.
 * - `…:a` LIST: login result JSON, newest first, `LTRIM`med to `MAX_LOGIN_RESULTS`.
 *
 * Every key gets an absolute `PEXPIREAT` of bucket end + 65 min, so nothing slides.
 * Keys from the pre-window format (`ip_profile:{org}:{ip}`, `…:layers`, …) are never read and
 * expire on their own within an hour of the last write by an old worker.
 */
export function buildIpProfileKey(organizationId: string, ip: string): string {
  return `ip_profile:${organizationId}:${ip}`;
}

function bucketKeys(organizationId: string, ip: string, startMs: number) {
  const prefix = `${buildIpProfileKey(organizationId, ip)}:w:${startMs}`;
  return {
    counters: `${prefix}:c`,
    seen: `${prefix}:t`,
    timeline: `${prefix}:l`,
    logins: `${prefix}:a`,
  };
}

const COUNTER_FIELDS: ReadonlyArray<readonly [keyof IpProfileCounters, string]> = [
  ["firewallBlocks", "firewall_blocks"],
  ["httpResponses", "http_responses"],
  ["http4xx", "http_4xx"],
  ["http5xx", "http_5xx"],
  ["authFailures", "auth_failures"],
  ["authSuccesses", "auth_successes"],
  ["appErrors", "app_errors"],
  ["sensitiveProbes", "sensitive_probes"],
];

/** Redis commands that apply one delta (see `mergeIpProfileBucket` for the pure mirror). */
function queueBucketWrite(
  tx: ChainableCommander,
  organizationId: string,
  ip: string,
  delta: IpProfileBucket,
): void {
  const keys = bucketKeys(organizationId, ip, delta.startMs);
  const expiresAt = bucketExpiresAtMs(delta.startMs);

  tx.hincrby(keys.counters, "total_events", delta.totalEvents);
  for (const [name, field] of COUNTER_FIELDS) {
    if (delta.counters[name] > 0) {
      tx.hincrby(keys.counters, field, delta.counters[name]);
    }
  }
  const members: string[] = [
    ...delta.layers.map((value) => `layer:${value}`),
    ...delta.ports.map((value) => `port:${value}`),
    ...delta.paths.map((value) => `path:${value}`),
    ...delta.usernames.map((value) => `user:${value}`),
    ...delta.hosts.map((value) => `host:${value}`),
    ...delta.blockedPorts.map((value) => `blocked:${value}`),
    ...delta.paths4xx.map((value) => `4xx:${value}`),
  ];
  if (members.length > 0) {
    tx.hset(keys.counters, Object.fromEntries(members.map((member) => [member, "1"])));
  }
  tx.pexpireat(keys.counters, expiresAt);

  tx.zadd(keys.seen, "LT", delta.firstSeenMs, "first");
  tx.zadd(keys.seen, "GT", delta.lastSeenMs, "last");
  tx.pexpireat(keys.seen, expiresAt);

  if (delta.timeline.length > 0) {
    tx.lpush(keys.timeline, ...delta.timeline.map((entry) => JSON.stringify(entry)));
    tx.ltrim(keys.timeline, 0, MAX_TIMELINE_ENTRIES - 1);
    tx.pexpireat(keys.timeline, expiresAt);
  }
  if (delta.logins.length > 0) {
    tx.lpush(keys.logins, ...delta.logins.map((entry) => JSON.stringify(entry)));
    tx.ltrim(keys.logins, 0, MAX_LOGIN_RESULTS - 1);
    tx.pexpireat(keys.logins, expiresAt);
  }
}

const READS_PER_BUCKET = 4;

function queueWindowRead(
  tx: ChainableCommander,
  organizationId: string,
  ip: string,
  nowMs: number,
): number[] {
  const starts = windowBucketStarts(nowMs);
  for (const startMs of starts) {
    const keys = bucketKeys(organizationId, ip, startMs);
    tx.hgetall(keys.counters);
    tx.zrange(keys.seen, 0, -1, "WITHSCORES");
    tx.lrange(keys.timeline, 0, MAX_TIMELINE_ENTRIES - 1);
    tx.lrange(keys.logins, 0, MAX_LOGIN_RESULTS - 1);
  }
  return starts;
}

function parseCount(value: string | undefined): number {
  if (!value) {
    return 0;
  }
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function parseTimelineEntries(rawEntries: readonly string[]): TimelineDigestEntry[] {
  const parsed: TimelineDigestEntry[] = [];
  for (const item of rawEntries) {
    try {
      const value = JSON.parse(item) as Partial<TimelineDigestEntry>;
      if (
        typeof value.timestamp === "string" &&
        typeof value.layer === "string" &&
        isLogSourceLayer(value.layer) &&
        typeof value.summary === "string"
      ) {
        parsed.push({
          timestamp: value.timestamp,
          layer: value.layer,
          serviceName: typeof value.serviceName === "string" ? value.serviceName : null,
          action: typeof value.action === "string" ? value.action : null,
          outcome: typeof value.outcome === "string" ? value.outcome : null,
          statusCode: typeof value.statusCode === "number" ? value.statusCode : null,
          dstPort: typeof value.dstPort === "number" ? value.dstPort : null,
          endpoint: typeof value.endpoint === "string" ? value.endpoint : null,
          summary: value.summary,
        });
      }
    } catch {
      // Ignore malformed cached timeline entries.
    }
  }
  return parsed;
}

function parseLoginResults(rawEntries: readonly string[]): LoginResult[] {
  const parsed: LoginResult[] = [];
  for (const item of rawEntries) {
    try {
      const value = JSON.parse(item) as Partial<LoginResult>;
      if (
        typeof value.timeMs === "number" &&
        (value.result === "success" || value.result === "failed" || value.result === "unknown_user")
      ) {
        parsed.push({
          timeMs: value.timeMs,
          result: value.result,
          srcPort: typeof value.srcPort === "number" ? value.srcPort : null,
          username: typeof value.username === "string" ? value.username : null,
        });
      }
    } catch {
      // Ignore malformed cached entries.
    }
  }
  return parsed;
}

function parsePort(value: string): number | null {
  const port = Number.parseInt(value, 10);
  return Number.isInteger(port) && port >= 0 && port <= 65_535 ? port : null;
}

function parseBucket(
  startMs: number,
  hash: Record<string, string>,
  seen: readonly string[],
  timeline: readonly string[],
  logins: readonly string[],
): IpProfileBucket | null {
  const totalEvents = parseCount(hash.total_events);
  if (totalEvents === 0) {
    return null;
  }

  const counters = { ...EMPTY_COUNTERS };
  for (const [name, field] of COUNTER_FIELDS) {
    counters[name] = parseCount(hash[field]);
  }

  const layers: IpProfileBucket["layers"][number][] = [];
  const ports: number[] = [];
  const paths: string[] = [];
  const usernames: string[] = [];
  const hosts: string[] = [];
  const blockedPorts: number[] = [];
  const paths4xx: string[] = [];
  for (const field of Object.keys(hash)) {
    const separator = field.indexOf(":");
    if (separator < 0) {
      continue;
    }
    const kind = field.slice(0, separator);
    const value = field.slice(separator + 1);
    if (kind === "layer" && isLogSourceLayer(value)) {
      layers.push(value);
    } else if (kind === "port" || kind === "blocked") {
      const port = parsePort(value);
      if (port !== null) {
        (kind === "port" ? ports : blockedPorts).push(port);
      }
    } else if (kind === "path") {
      paths.push(value);
    } else if (kind === "user") {
      usernames.push(value);
    } else if (kind === "host") {
      hosts.push(value);
    } else if (kind === "4xx") {
      paths4xx.push(value);
    }
  }

  // ZRANGE … WITHSCORES returns [member, score, member, score, …].
  let firstSeenMs = startMs;
  let lastSeenMs = startMs;
  for (let index = 0; index + 1 < seen.length; index += 2) {
    const score = Number(seen[index + 1]);
    if (!Number.isFinite(score)) {
      continue;
    }
    if (seen[index] === "first") {
      firstSeenMs = score;
    } else if (seen[index] === "last") {
      lastSeenMs = score;
    }
  }

  return {
    startMs,
    firstSeenMs,
    lastSeenMs,
    totalEvents,
    counters,
    layers,
    ports,
    paths,
    usernames,
    hosts,
    blockedPorts,
    paths4xx,
    logins: parseLoginResults(logins),
    timeline: parseTimelineEntries(timeline),
  };
}

/** Parse the tail of a MULTI result produced by `queueWindowRead`, or null on any error. */
function parseWindowRead(
  results: Array<[Error | null, unknown]>,
  starts: readonly number[],
): IpProfileBucket[] | null {
  const tail = results.slice(-starts.length * READS_PER_BUCKET);
  if (tail.length !== starts.length * READS_PER_BUCKET || tail.some(([error]) => error)) {
    return null;
  }
  const buckets: IpProfileBucket[] = [];
  starts.forEach((startMs, index) => {
    const offset = index * READS_PER_BUCKET;
    const bucket = parseBucket(
      startMs,
      (tail[offset]?.[1] as Record<string, string> | null) ?? {},
      (tail[offset + 1]?.[1] as string[] | null) ?? [],
      (tail[offset + 2]?.[1] as string[] | null) ?? [],
      (tail[offset + 3]?.[1] as string[] | null) ?? [],
    );
    if (bucket) {
      buckets.push(bucket);
    }
  });
  return buckets;
}

/**
 * Sliding 60-minute per-IP profiles in Redis. Aggregation lives in `ip-profile-window.ts`;
 * this service only stores and loads buckets.
 */
@Injectable()
export class IpProfileService {
  private readonly logger = new Logger(IpProfileService.name);

  constructor(private readonly redis: RedisService) {}

  async recordBatchEvents(
    organizationId: string,
    hostId: string,
    events: readonly NormalizedEventFields[],
    nowMs: number = Date.now(),
  ): Promise<Map<string, IpProfile>> {
    const profiles = new Map<string, IpProfile>();
    for (const [ip, ipEvents] of groupEventsByIp(events)) {
      const profile = await this.updateIpProfile(organizationId, hostId, ip, ipEvents, nowMs);
      if (profile) {
        profiles.set(ip, profile);
      }
    }
    return profiles;
  }

  async getProfile(
    organizationId: string,
    ip: string,
    nowMs: number = Date.now(),
  ): Promise<IpProfile | null> {
    const client = this.redis.getClient();
    if (!client) {
      return null;
    }

    try {
      const tx = client.multi();
      const starts = queueWindowRead(tx, organizationId, ip, nowMs);
      const results = await tx.exec();
      const buckets = results ? parseWindowRead(results, starts) : null;
      return buckets ? buildIpProfileFromBuckets(organizationId, ip, buckets, nowMs) : null;
    } catch (error) {
      this.logger.warn(
        `Failed to read Redis IP profile for ${ip}: ${error instanceof Error ? error.message : String(error)}`,
      );
      return null;
    }
  }

  async clearOrganizationProfiles(organizationId: string): Promise<number> {
    const client = this.redis.getClient();
    if (!client) {
      return 0;
    }

    let deletedCount = 0;
    try {
      let cursor = "0";
      const pattern = `ip_profile:${organizationId}:*`;
      do {
        const [nextCursor, keys] = await client.scan(cursor, "MATCH", pattern, "COUNT", 200);
        cursor = nextCursor;
        if (keys.length > 0) {
          deletedCount += await client.del(...keys);
        }
      } while (cursor !== "0");
    } catch (error) {
      // Non-fatal: IP profile buckets expire on their own within ~70 minutes.
      this.logger.warn(
        `Failed to clear Redis IP profiles for org ${organizationId}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }

    return deletedCount;
  }

  private async updateIpProfile(
    organizationId: string,
    hostId: string,
    ip: string,
    events: readonly NormalizedEventFields[],
    nowMs: number,
  ): Promise<IpProfile | null> {
    const client = this.redis.getClient();
    if (!client) {
      return buildBatchOnlyIpProfile(organizationId, ip, hostId, events, nowMs);
    }

    try {
      // Apply the deltas and read back the post-update window in one MULTI/EXEC round trip.
      const tx = client.multi();
      for (const delta of buildIpProfileBucketDeltas(hostId, events, nowMs)) {
        queueBucketWrite(tx, organizationId, ip, delta);
      }
      const starts = queueWindowRead(tx, organizationId, ip, nowMs);
      const results = await tx.exec();
      const buckets = results ? parseWindowRead(results, starts) : null;
      if (!buckets) {
        return buildBatchOnlyIpProfile(organizationId, ip, hostId, events, nowMs);
      }
      return resolveRecordedIpProfile(organizationId, ip, hostId, events, buckets, nowMs);
    } catch (error) {
      this.logger.warn(
        `Redis IP profile update failed for ${ip}, falling back to in-batch profile: ${error instanceof Error ? error.message : String(error)}`,
      );
      return buildBatchOnlyIpProfile(organizationId, ip, hostId, events, nowMs);
    }
  }
}
