/**
 * Pure sliding-window aggregation for per-IP profiles.
 *
 * This module has no Redis or NestJS dependency so offline tooling (log export, replay,
 * model training) can run log events through exactly the same logic as production.
 * `IpProfileService` is a thin Redis storage layer around it, and `IpProfileReplayStore`
 * is the in-process storage layer for replay.
 *
 * ## Window model
 *
 * Time is cut into fixed `IP_PROFILE_BUCKET_MS` (5 min) buckets aligned to the Unix epoch.
 * A profile at time `now` aggregates every bucket that overlaps `[now − 60 min, now]`,
 * i.e. the 13 buckets whose start lies in `[bucketStart(now − 60 min), bucketStart(now)]`.
 * The profile therefore always covers the last 60 minutes, plus up to 5 extra minutes from
 * the partially overlapping oldest bucket.
 *
 * ## Event time
 *
 * Each event is bucketed by its normalized `timestamp`:
 * - Future timestamps (clock skew) are clamped to `now`.
 * - Events whose (clamped) time falls before the window start are dropped from the
 *   persistent window; they would never be read again.
 * - Non-finite timestamps are treated as `now`.
 * `firstSeenAt` / `lastSeenAt` use these effective (clamped) times; timeline entries keep
 * the original event timestamp for display.
 */
import type { LogSourceLayer, TimelineDigestEntry } from "../database/schema.js";
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { hasSensitiveWebProbe } from "./fallback-scorer.js";
import type { IpProfile, IpProfileBehavior, IpProfileCounters } from "./ip-profile.types.js";
import {
  type LoginResult,
  loginResultOf,
  MAX_LOGIN_RESULTS,
  summarizeLogins,
} from "./login-attempts.js";

export const IP_PROFILE_WINDOW_MS = 60 * 60_000;
export const IP_PROFILE_BUCKET_MS = 5 * 60_000;
/** Buckets that can overlap the window: 60 / 5 full buckets plus the partial oldest one. */
export const IP_PROFILE_WINDOW_BUCKETS = IP_PROFILE_WINDOW_MS / IP_PROFILE_BUCKET_MS + 1;
/**
 * A bucket is last read when `now` reaches `bucketEnd + window`; storage keeps it one more
 * bucket length as grace, so it expires ~65 minutes after the bucket ends.
 */
export const IP_PROFILE_BUCKET_RETENTION_MS = IP_PROFILE_WINDOW_MS + IP_PROFILE_BUCKET_MS;

/** Per-batch, per-bucket caps on new set members. Profiles apply the same caps on read. */
export const MAX_TRACKED_PORTS = 50;
export const MAX_TRACKED_PATHS = 50;
export const MAX_TRACKED_USERNAMES = 30;
export const MAX_TRACKED_HOSTS = 20;
/** Timeline entries kept per bucket and returned per profile. */
export const MAX_TIMELINE_ENTRIES = 25;

export const LAYER_ORDER: readonly LogSourceLayer[] = [
  "firewall",
  "nginx",
  "custom_app",
  "linux_auth",
];
const VALID_LAYERS = new Set<LogSourceLayer>(LAYER_ORDER);

export function isLogSourceLayer(value: string): value is LogSourceLayer {
  return VALID_LAYERS.has(value as LogSourceLayer);
}

/**
 * One time bucket of a profile. Used both as a per-batch delta and as the stored state of a
 * bucket; `mergeIpProfileBucket` applies a delta to stored state.
 */
export interface IpProfileBucket {
  readonly startMs: number;
  readonly firstSeenMs: number;
  readonly lastSeenMs: number;
  readonly totalEvents: number;
  readonly counters: IpProfileCounters;
  readonly layers: readonly LogSourceLayer[];
  readonly ports: readonly number[];
  readonly paths: readonly string[];
  readonly usernames: readonly string[];
  readonly hosts: readonly string[];
  readonly blockedPorts: readonly number[];
  readonly paths4xx: readonly string[];
  /** Same order and cap rules as `timeline`, with `MAX_LOGIN_RESULTS`. */
  readonly logins: readonly LoginResult[];
  /**
   * Delta: chronological ascending (oldest first), at most `MAX_TIMELINE_ENTRIES`.
   * Stored state: most recently inserted first, at most `MAX_TIMELINE_ENTRIES`
   * (the order `LPUSH` + `LTRIM` produces).
   */
  readonly timeline: readonly TimelineDigestEntry[];
}

export const EMPTY_COUNTERS: IpProfileCounters = {
  firewallBlocks: 0,
  httpResponses: 0,
  http4xx: 0,
  http5xx: 0,
  authFailures: 0,
  authSuccesses: 0,
  appErrors: 0,
  sensitiveProbes: 0,
};

export const EMPTY_BEHAVIOR: IpProfileBehavior = {
  blockedPorts: 0,
  distinct4xxPaths: 0,
  peak4xxPerBucket: 0,
  loginAttempts: 0,
  loginAttemptsPeakPerMinute: 0,
  fastLoginAttempts: 0,
  loginAttemptUsernames: 0,
  loginFailureStreakMinutes: 0,
};

export function bucketStartMs(timeMs: number): number {
  return Math.floor(timeMs / IP_PROFILE_BUCKET_MS) * IP_PROFILE_BUCKET_MS;
}

/** Start of the oldest bucket that overlaps `[now − window, now]`. */
export function windowStartMs(nowMs: number): number {
  return bucketStartMs(nowMs - IP_PROFILE_WINDOW_MS);
}

/** Bucket starts overlapping `[now − window, now]`, oldest first. */
export function windowBucketStarts(nowMs: number): number[] {
  const first = windowStartMs(nowMs);
  return Array.from(
    { length: IP_PROFILE_WINDOW_BUCKETS },
    (_, index) => first + index * IP_PROFILE_BUCKET_MS,
  );
}

/** Absolute expiry time for a stored bucket. */
export function bucketExpiresAtMs(startMs: number): number {
  return startMs + IP_PROFILE_BUCKET_MS + IP_PROFILE_BUCKET_RETENTION_MS;
}

export function groupEventsByIp(
  events: readonly NormalizedEventFields[],
): Map<string, NormalizedEventFields[]> {
  const eventsByIp = new Map<string, NormalizedEventFields[]>();
  for (const event of events) {
    if (!event.srcIp) {
      continue;
    }
    const list = eventsByIp.get(event.srcIp);
    if (list) {
      list.push(event);
    } else {
      eventsByIp.set(event.srcIp, [event]);
    }
  }
  return eventsByIp;
}

function formatSummary(event: NormalizedEventFields): string {
  if (event.rawMessage && event.rawMessage.trim().length > 0) {
    const trimmed = event.rawMessage.trim();
    return trimmed.length > 240 ? `${trimmed.slice(0, 237)}...` : trimmed;
  }

  const parts = [
    event.serviceName ?? event.sourceLayer,
    event.action,
    event.httpMethod && event.endpoint ? `${event.httpMethod} ${event.endpoint}` : event.endpoint,
    event.statusCode !== null && event.statusCode !== undefined ? String(event.statusCode) : null,
    event.outcome,
  ].filter((part): part is string => Boolean(part));

  return parts.length > 0 ? parts.join(" ") : event.sourceLayer;
}

function isFirewallBlock(event: NormalizedEventFields): boolean {
  if (event.sourceLayer !== "firewall") {
    return false;
  }
  const action = event.action?.toLowerCase() ?? "";
  return (
    event.outcome === "denied" ||
    action.includes("block") ||
    action.includes("deny") ||
    action.includes("drop")
  );
}

const SSHD_PAM_RE = /\bpam_[\w-]+\(sshd:/;

function isSshdPamEvent(event: NormalizedEventFields): boolean {
  return event.serviceName === "sshd" || SSHD_PAM_RE.test(event.rawMessage ?? "");
}

export function isAuthFailure(event: NormalizedEventFields): boolean {
  if (event.outcome !== "failure") {
    return false;
  }
  if (event.sourceLayer === "linux_auth") {
    // One mistyped SSH password also logs a PAM `authentication failure` and a
    // preauth disconnect; count only the sshd `Failed …`/`Invalid user` lines.
    if (event.action === "ssh_disconnect") {
      return false;
    }
    if (event.action === "pam_auth") {
      return !isSshdPamEvent(event);
    }
    return true;
  }
  const action = event.action?.toLowerCase() ?? "";
  return action.includes("auth") || action.includes("login");
}

export function isAuthSuccess(event: NormalizedEventFields): boolean {
  if (event.outcome !== "success") {
    return false;
  }
  const action = event.action?.toLowerCase() ?? "";
  return action === "win_logon" || action.includes("login");
}

function isTcpPort(port: number | null | undefined): port is number {
  return Number.isInteger(port) && Number(port) >= 0 && Number(port) <= 65_535;
}

function isAppError(event: NormalizedEventFields): boolean {
  if (event.sourceLayer !== "custom_app") {
    return false;
  }
  return (
    event.outcome === "failure" ||
    event.severityInitial === "high" ||
    event.severityInitial === "critical"
  );
}

function toTimelineEntry(event: NormalizedEventFields): TimelineDigestEntry {
  return {
    timestamp: event.timestamp.toISOString(),
    layer: event.sourceLayer,
    serviceName: event.serviceName ?? null,
    action: event.action ?? null,
    outcome: event.outcome ?? null,
    statusCode: event.statusCode ?? null,
    dstPort: event.dstPort ?? null,
    endpoint: event.endpoint ?? null,
    summary: formatSummary(event),
  };
}

/** Effective event time: clamped to `now` for future skew; non-finite times become `now`. */
export function effectiveEventTimeMs(event: NormalizedEventFields, nowMs: number): number {
  const tsMs = event.timestamp.getTime();
  return Number.isFinite(tsMs) ? Math.min(tsMs, nowMs) : nowMs;
}

interface MutableBucket {
  firstSeenMs: number;
  lastSeenMs: number;
  totalEvents: number;
  counters: { -readonly [K in keyof IpProfileCounters]: number };
  layers: Set<LogSourceLayer>;
  ports: Set<number>;
  paths: Set<string>;
  usernames: Set<string>;
  blockedPorts: Set<number>;
  paths4xx: Set<string>;
  logins: LoginResult[];
  timeline: TimelineDigestEntry[];
}

/**
 * Turn one batch of events from a single IP into per-bucket deltas, oldest bucket first.
 * Events older than the window at `nowMs` are dropped.
 */
export function buildIpProfileBucketDeltas(
  hostId: string,
  events: readonly NormalizedEventFields[],
  nowMs: number,
): IpProfileBucket[] {
  const minStart = windowStartMs(nowMs);
  const buckets = new Map<number, MutableBucket>();

  for (const event of events) {
    const timeMs = effectiveEventTimeMs(event, nowMs);
    const start = bucketStartMs(timeMs);
    if (start < minStart) {
      continue;
    }

    let bucket = buckets.get(start);
    if (!bucket) {
      bucket = {
        firstSeenMs: timeMs,
        lastSeenMs: timeMs,
        totalEvents: 0,
        counters: { ...EMPTY_COUNTERS },
        layers: new Set(),
        ports: new Set(),
        paths: new Set(),
        usernames: new Set(),
        blockedPorts: new Set(),
        paths4xx: new Set(),
        logins: [],
        timeline: [],
      };
      buckets.set(start, bucket);
    }

    bucket.firstSeenMs = Math.min(bucket.firstSeenMs, timeMs);
    bucket.lastSeenMs = Math.max(bucket.lastSeenMs, timeMs);
    bucket.totalEvents += 1;
    bucket.layers.add(event.sourceLayer);

    if (isFirewallBlock(event)) {
      bucket.counters.firewallBlocks += 1;
      if (isTcpPort(event.dstPort) && bucket.blockedPorts.size < MAX_TRACKED_PORTS) {
        bucket.blockedPorts.add(event.dstPort);
      }
    }
    if (event.statusCode !== null && event.statusCode !== undefined) {
      bucket.counters.httpResponses += 1;
      if (event.statusCode >= 400 && event.statusCode < 500) {
        bucket.counters.http4xx += 1;
        if (event.endpoint && bucket.paths4xx.size < MAX_TRACKED_PATHS) {
          bucket.paths4xx.add((event.endpoint.split("?", 1)[0] ?? "").slice(0, 200));
        }
      } else if (event.statusCode >= 500 && event.statusCode < 600) {
        bucket.counters.http5xx += 1;
      }
    }
    const authFailed = isAuthFailure(event);
    if (authFailed) {
      bucket.counters.authFailures += 1;
    }
    const authSucceeded = isAuthSuccess(event);
    if (authSucceeded) {
      bucket.counters.authSuccesses += 1;
    }
    if (authFailed || authSucceeded) {
      bucket.logins.push(loginResultOf(event, timeMs, authFailed));
    }
    if (isAppError(event)) {
      bucket.counters.appErrors += 1;
    }
    if (event.endpoint && hasSensitiveWebProbe([event.endpoint])) {
      bucket.counters.sensitiveProbes += 1;
    }

    if (isTcpPort(event.dstPort) && bucket.ports.size < MAX_TRACKED_PORTS) {
      bucket.ports.add(event.dstPort);
    }
    if (event.endpoint && bucket.paths.size < MAX_TRACKED_PATHS) {
      bucket.paths.add(event.endpoint.slice(0, 200));
    }
    if (event.username && bucket.usernames.size < MAX_TRACKED_USERNAMES) {
      bucket.usernames.add(event.username.slice(0, 120));
    }

    bucket.timeline.push(toTimelineEntry(event));
  }

  return [...buckets.entries()]
    .sort(([a], [b]) => a - b)
    .map(([startMs, bucket]) => ({
      startMs,
      firstSeenMs: bucket.firstSeenMs,
      lastSeenMs: bucket.lastSeenMs,
      totalEvents: bucket.totalEvents,
      counters: bucket.counters,
      layers: LAYER_ORDER.filter((layer) => bucket.layers.has(layer)),
      ports: [...bucket.ports],
      paths: [...bucket.paths],
      usernames: [...bucket.usernames],
      hosts: [hostId],
      blockedPorts: [...bucket.blockedPorts],
      paths4xx: [...bucket.paths4xx],
      logins: bucket.logins.sort((a, b) => a.timeMs - b.timeMs).slice(-MAX_LOGIN_RESULTS),
      timeline: bucket.timeline
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
        .slice(-MAX_TIMELINE_ENTRIES),
    }));
}

function union<T>(a: readonly T[], b: readonly T[]): T[] {
  return [...new Set([...a, ...b])];
}

/**
 * Apply a delta to a stored bucket. Mirrors the Redis commands `IpProfileService` issues:
 * HINCRBY counters, HSET set members, ZADD LT/GT for first/last seen, LPUSH + LTRIM timeline
 * and logins.
 */
export function mergeIpProfileBucket(
  stored: IpProfileBucket | undefined,
  delta: IpProfileBucket,
): IpProfileBucket {
  const pushed = [...delta.timeline].reverse();
  const pushedLogins = [...delta.logins].reverse();
  if (!stored) {
    return { ...delta, logins: pushedLogins, timeline: pushed.slice(0, MAX_TIMELINE_ENTRIES) };
  }
  return {
    startMs: stored.startMs,
    firstSeenMs: Math.min(stored.firstSeenMs, delta.firstSeenMs),
    lastSeenMs: Math.max(stored.lastSeenMs, delta.lastSeenMs),
    totalEvents: stored.totalEvents + delta.totalEvents,
    counters: {
      firewallBlocks: stored.counters.firewallBlocks + delta.counters.firewallBlocks,
      httpResponses: stored.counters.httpResponses + delta.counters.httpResponses,
      http4xx: stored.counters.http4xx + delta.counters.http4xx,
      http5xx: stored.counters.http5xx + delta.counters.http5xx,
      authFailures: stored.counters.authFailures + delta.counters.authFailures,
      authSuccesses: stored.counters.authSuccesses + delta.counters.authSuccesses,
      appErrors: stored.counters.appErrors + delta.counters.appErrors,
      sensitiveProbes: stored.counters.sensitiveProbes + delta.counters.sensitiveProbes,
    },
    layers: union(stored.layers, delta.layers),
    ports: union(stored.ports, delta.ports),
    paths: union(stored.paths, delta.paths),
    usernames: union(stored.usernames, delta.usernames),
    hosts: union(stored.hosts, delta.hosts),
    blockedPorts: union(stored.blockedPorts, delta.blockedPorts),
    paths4xx: union(stored.paths4xx, delta.paths4xx),
    logins: [...pushedLogins, ...stored.logins].slice(0, MAX_LOGIN_RESULTS),
    timeline: [...pushed, ...stored.timeline].slice(0, MAX_TIMELINE_ENTRIES),
  };
}

/**
 * Sum counters and union sets across the buckets that overlap the window at `nowMs`.
 * Buckets outside the window are ignored. Returns null when no in-window bucket has events.
 */
export function buildIpProfileFromBuckets(
  organizationId: string,
  ip: string,
  buckets: readonly IpProfileBucket[],
  nowMs: number,
): IpProfile | null {
  const minStart = windowStartMs(nowMs);
  const maxStart = bucketStartMs(nowMs);
  const inWindow = buckets
    .filter((bucket) => bucket.startMs >= minStart && bucket.startMs <= maxStart)
    .filter((bucket) => bucket.totalEvents > 0)
    .sort((a, b) => b.startMs - a.startMs);
  if (inWindow.length === 0) {
    return null;
  }

  let firstSeenMs = Number.POSITIVE_INFINITY;
  let lastSeenMs = Number.NEGATIVE_INFINITY;
  let totalEvents = 0;
  const counters = { ...EMPTY_COUNTERS };
  const layers = new Set<LogSourceLayer>();
  const ports = new Set<number>();
  const paths = new Set<string>();
  const usernames = new Set<string>();
  const hosts = new Set<string>();
  const blockedPorts = new Set<number>();
  const paths4xx = new Set<string>();
  const logins: LoginResult[] = [];
  const timeline: TimelineDigestEntry[] = [];
  let peak4xxPerBucket = 0;

  for (const bucket of inWindow) {
    firstSeenMs = Math.min(firstSeenMs, bucket.firstSeenMs);
    lastSeenMs = Math.max(lastSeenMs, bucket.lastSeenMs);
    totalEvents += bucket.totalEvents;
    counters.firewallBlocks += bucket.counters.firewallBlocks;
    counters.httpResponses += bucket.counters.httpResponses;
    counters.http4xx += bucket.counters.http4xx;
    counters.http5xx += bucket.counters.http5xx;
    counters.authFailures += bucket.counters.authFailures;
    counters.authSuccesses += bucket.counters.authSuccesses;
    counters.appErrors += bucket.counters.appErrors;
    counters.sensitiveProbes += bucket.counters.sensitiveProbes;
    for (const layer of bucket.layers) layers.add(layer);
    for (const port of bucket.ports) ports.add(port);
    for (const path of bucket.paths) paths.add(path);
    for (const username of bucket.usernames) usernames.add(username);
    for (const host of bucket.hosts) hosts.add(host);
    for (const port of bucket.blockedPorts) blockedPorts.add(port);
    for (const path of bucket.paths4xx) paths4xx.add(path);
    peak4xxPerBucket = Math.max(peak4xxPerBucket, bucket.counters.http4xx);
    logins.push(...bucket.logins);
    timeline.push(...bucket.timeline);
  }

  return {
    organizationId,
    ip,
    firstSeenAt: new Date(firstSeenMs).toISOString(),
    lastSeenAt: new Date(lastSeenMs).toISOString(),
    totalEvents,
    counters,
    behavior: {
      blockedPorts: Math.min(blockedPorts.size, MAX_TRACKED_PORTS),
      distinct4xxPaths: Math.min(paths4xx.size, MAX_TRACKED_PATHS),
      peak4xxPerBucket,
      ...summarizeLogins(logins),
    },
    layersTouched: LAYER_ORDER.filter((layer) => layers.has(layer)),
    targetedPorts: [...ports].sort((a, b) => a - b).slice(0, MAX_TRACKED_PORTS),
    targetedPaths: [...paths].sort().slice(0, MAX_TRACKED_PATHS),
    targetedUsernames: [...usernames].sort().slice(0, MAX_TRACKED_USERNAMES),
    targetedHosts: [...hosts].sort().slice(0, MAX_TRACKED_HOSTS),
    // Newest first. Stable sort keeps insertion order for equal timestamps.
    timeline: timeline
      .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
      .slice(0, MAX_TIMELINE_ENTRIES),
  };
}

/**
 * Profile of one batch on its own, with the window anchored at the batch's newest event
 * (never later than `nowMs`). Used when Redis is unavailable, and when every event in the
 * batch is older than the live window (e.g. an agent uploading a backlog) so the batch is
 * still scored without polluting the live window.
 */
export function buildBatchOnlyIpProfile(
  organizationId: string,
  ip: string,
  hostId: string,
  events: readonly NormalizedEventFields[],
  nowMs: number,
): IpProfile | null {
  let anchorMs = Number.NEGATIVE_INFINITY;
  for (const event of events) {
    anchorMs = Math.max(anchorMs, effectiveEventTimeMs(event, nowMs));
  }
  if (!Number.isFinite(anchorMs)) {
    return null;
  }
  const deltas = buildIpProfileBucketDeltas(hostId, events, anchorMs);
  return buildIpProfileFromBuckets(organizationId, ip, deltas, anchorMs);
}

/**
 * The profile `recordBatch` reports for an IP: the live window after the batch was applied,
 * or the batch-only profile when the window holds nothing for this IP.
 */
export function resolveRecordedIpProfile(
  organizationId: string,
  ip: string,
  hostId: string,
  events: readonly NormalizedEventFields[],
  windowBuckets: readonly IpProfileBucket[],
  nowMs: number,
): IpProfile | null {
  return (
    buildIpProfileFromBuckets(organizationId, ip, windowBuckets, nowMs) ??
    buildBatchOnlyIpProfile(organizationId, ip, hostId, events, nowMs)
  );
}

/**
 * In-process storage for replaying logs offline through the production aggregation.
 * Same contract as `IpProfileService.recordBatchEvents` / `getProfile`, with explicit time.
 */
export class IpProfileReplayStore {
  private readonly buckets = new Map<string, Map<number, IpProfileBucket>>();

  recordBatch(
    organizationId: string,
    hostId: string,
    events: readonly NormalizedEventFields[],
    nowMs: number,
  ): Map<string, IpProfile> {
    const profiles = new Map<string, IpProfile>();
    for (const [ip, ipEvents] of groupEventsByIp(events)) {
      const stored = this.bucketsFor(organizationId, ip);
      for (const delta of buildIpProfileBucketDeltas(hostId, ipEvents, nowMs)) {
        stored.set(delta.startMs, mergeIpProfileBucket(stored.get(delta.startMs), delta));
      }
      this.prune(stored, nowMs);
      const profile = resolveRecordedIpProfile(
        organizationId,
        ip,
        hostId,
        ipEvents,
        [...stored.values()],
        nowMs,
      );
      if (profile) {
        profiles.set(ip, profile);
      }
    }
    return profiles;
  }

  getProfile(organizationId: string, ip: string, nowMs: number): IpProfile | null {
    const stored = this.buckets.get(`${organizationId}\u0000${ip}`);
    return stored
      ? buildIpProfileFromBuckets(organizationId, ip, [...stored.values()], nowMs)
      : null;
  }

  /**
   * Drop every IP whose buckets have all expired at `nowMs`. `recordBatch` only prunes the IPs a
   * batch touches; long replays call this periodically so memory stays bounded by the IPs active
   * in the last ~65 minutes rather than every IP ever seen.
   */
  pruneExpired(nowMs: number): void {
    for (const [key, stored] of this.buckets) {
      this.prune(stored, nowMs);
      if (stored.size === 0) {
        this.buckets.delete(key);
      }
    }
  }

  /** Number of IPs with stored buckets (for tests and memory accounting). */
  get trackedIps(): number {
    return this.buckets.size;
  }

  private bucketsFor(organizationId: string, ip: string): Map<number, IpProfileBucket> {
    const key = `${organizationId}\u0000${ip}`;
    let stored = this.buckets.get(key);
    if (!stored) {
      stored = new Map();
      this.buckets.set(key, stored);
    }
    return stored;
  }

  /** Drop buckets storage would have expired; they can never re-enter the window. */
  private prune(stored: Map<number, IpProfileBucket>, nowMs: number): void {
    for (const startMs of stored.keys()) {
      if (bucketExpiresAtMs(startMs) <= nowMs) {
        stored.delete(startMs);
      }
    }
  }
}
