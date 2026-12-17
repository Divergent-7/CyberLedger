import { Injectable, Logger } from "@nestjs/common";

import type { LogSourceLayer, TimelineDigestEntry } from "../database/schema.js";
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { RedisService } from "../redis/redis.service.js";
import type { IpProfile, IpProfileCounters } from "./ip-profile.types.js";

export const IP_PROFILE_TTL_SECONDS = 3_600;
export const MAX_TRACKED_PORTS = 50;
export const MAX_TRACKED_PATHS = 50;
export const MAX_TRACKED_USERNAMES = 30;
export const MAX_TRACKED_HOSTS = 20;
export const MAX_TIMELINE_ENTRIES = 25;

const VALID_LAYERS = new Set<LogSourceLayer>(["firewall", "nginx", "custom_app", "linux_auth"]);
const LAYER_ORDER: readonly LogSourceLayer[] = ["firewall", "nginx", "custom_app", "linux_auth"];

interface BatchIpDelta {
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly totalEvents: number;
  readonly counters: IpProfileCounters;
  readonly layers: LogSourceLayer[];
  readonly ports: string[];
  readonly paths: string[];
  readonly usernames: string[];
  readonly hosts: string[];
  readonly timeline: TimelineDigestEntry[];
}

export function buildIpProfileKey(organizationId: string, ip: string): string {
  return `ip_profile:${organizationId}:${ip}`;
}

function getProfileKeys(organizationId: string, ip: string) {
  const base = buildIpProfileKey(organizationId, ip);
  return {
    base,
    layers: `${base}:layers`,
    ports: `${base}:ports`,
    paths: `${base}:paths`,
    usernames: `${base}:usernames`,
    hosts: `${base}:hosts`,
    timeline: `${base}:timeline`,
  };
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

function buildBatchDelta(hostId: string, events: readonly NormalizedEventFields[]): BatchIpDelta {
  let firstTs = Number.POSITIVE_INFINITY;
  let lastTs = Number.NEGATIVE_INFINITY;
  let firewallBlocks = 0;
  let http4xx = 0;
  let http5xx = 0;
  let authFailures = 0;
  let authSuccesses = 0;
  let appErrors = 0;

  const layers = new Set<LogSourceLayer>();
  const ports = new Set<string>();
  const paths = new Set<string>();
  const usernames = new Set<string>();
  const timeline: TimelineDigestEntry[] = [];

  for (const event of events) {
    const tsMs = event.timestamp.getTime();
    if (tsMs < firstTs) {
      firstTs = tsMs;
    }
    if (tsMs > lastTs) {
      lastTs = tsMs;
    }

    layers.add(event.sourceLayer);

    if (isFirewallBlock(event)) {
      firewallBlocks += 1;
    }
    if (event.statusCode !== null && event.statusCode !== undefined) {
      if (event.statusCode >= 400 && event.statusCode < 500) {
        http4xx += 1;
      } else if (event.statusCode >= 500 && event.statusCode < 600) {
        http5xx += 1;
      }
    }
    if (isAuthFailure(event)) {
      authFailures += 1;
    }
    if (isAuthSuccess(event)) {
      authSuccesses += 1;
    }
    if (isAppError(event)) {
      appErrors += 1;
    }

    if (event.dstPort !== null && event.dstPort !== undefined && ports.size < MAX_TRACKED_PORTS) {
      ports.add(String(event.dstPort));
    }
    if (event.endpoint && paths.size < MAX_TRACKED_PATHS) {
      paths.add(event.endpoint.slice(0, 200));
    }
    if (event.username && usernames.size < MAX_TRACKED_USERNAMES) {
      usernames.add(event.username.slice(0, 120));
    }

    timeline.push({
      timestamp: event.timestamp.toISOString(),
      layer: event.sourceLayer,
      serviceName: event.serviceName ?? null,
      action: event.action ?? null,
      outcome: event.outcome ?? null,
      statusCode: event.statusCode ?? null,
      dstPort: event.dstPort ?? null,
      endpoint: event.endpoint ?? null,
      summary: formatSummary(event),
    });
  }

  // Sort chronologically ascending so LPUSH leaves the newest entries at index 0.
  timeline.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const boundedTimeline = timeline.slice(-MAX_TIMELINE_ENTRIES);

  const nowIso = new Date().toISOString();
  const firstSeenAt = Number.isFinite(firstTs) ? new Date(firstTs).toISOString() : nowIso;
  const lastSeenAt = Number.isFinite(lastTs) ? new Date(lastTs).toISOString() : nowIso;

  return {
    firstSeenAt,
    lastSeenAt,
    totalEvents: events.length,
    counters: {
      firewallBlocks,
      http4xx,
      http5xx,
      authFailures,
      authSuccesses,
      appErrors,
    },
    layers: LAYER_ORDER.filter((layer) => layers.has(layer)),
    ports: [...ports],
    paths: [...paths],
    usernames: [...usernames],
    hosts: [hostId],
    timeline: boundedTimeline,
  };
}

function buildFallbackProfile(organizationId: string, ip: string, delta: BatchIpDelta): IpProfile {
  return {
    organizationId,
    ip,
    firstSeenAt: delta.firstSeenAt,
    lastSeenAt: delta.lastSeenAt,
    totalEvents: delta.totalEvents,
    counters: delta.counters,
    layersTouched: delta.layers,
    targetedPorts: delta.ports
      .map((value) => Number.parseInt(value, 10))
      .filter((port) => Number.isInteger(port))
      .sort((a, b) => a - b)
      .slice(0, MAX_TRACKED_PORTS),
    targetedPaths: [...delta.paths].sort().slice(0, MAX_TRACKED_PATHS),
    targetedUsernames: [...delta.usernames].sort().slice(0, MAX_TRACKED_USERNAMES),
    targetedHosts: [...delta.hosts].slice(0, MAX_TRACKED_HOSTS),
    timeline: [...delta.timeline].reverse(),
  };
}

function parseIntOrZero(value: string | undefined): number {
  if (!value) {
    return 0;
  }
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function parseTimelineEntries(rawEntries: unknown): TimelineDigestEntry[] {
  if (!Array.isArray(rawEntries)) {
    return [];
  }

  const parsed: TimelineDigestEntry[] = [];
  for (const item of rawEntries) {
    if (typeof item !== "string") {
      continue;
    }
    try {
      const value = JSON.parse(item) as Partial<TimelineDigestEntry>;
      if (
        typeof value.timestamp === "string" &&
        typeof value.layer === "string" &&
        VALID_LAYERS.has(value.layer) &&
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
  return parsed.slice(0, MAX_TIMELINE_ENTRIES);
}

function parseProfileFromRedisValues(
  organizationId: string,
  ip: string,
  hash: Record<string, string>,
  layers: string[],
  ports: string[],
  paths: string[],
  usernames: string[],
  hosts: string[],
  timelineRaw: string[],
): IpProfile | null {
  const totalEvents = parseIntOrZero(hash.total_events);
  if (totalEvents === 0 && Object.keys(hash).length === 0) {
    return null;
  }

  const nowIso = new Date().toISOString();
  const layerSet = new Set<LogSourceLayer>(
    layers.filter((layer): layer is LogSourceLayer => VALID_LAYERS.has(layer as LogSourceLayer)),
  );

  return {
    organizationId,
    ip,
    firstSeenAt: hash.first_seen_at || nowIso,
    lastSeenAt: hash.last_seen_at || nowIso,
    totalEvents,
    counters: {
      firewallBlocks: parseIntOrZero(hash.firewall_blocks),
      http4xx: parseIntOrZero(hash.http_4xx),
      http5xx: parseIntOrZero(hash.http_5xx),
      authFailures: parseIntOrZero(hash.auth_failures),
      authSuccesses: parseIntOrZero(hash.auth_successes),
      appErrors: parseIntOrZero(hash.app_errors),
    },
    layersTouched: LAYER_ORDER.filter((layer) => layerSet.has(layer)),
    targetedPorts: ports
      .map((value) => Number.parseInt(value, 10))
      .filter((port) => Number.isInteger(port) && port >= 0 && port <= 65_535)
      .sort((a, b) => a - b)
      .slice(0, MAX_TRACKED_PORTS),
    targetedPaths: [...paths].sort().slice(0, MAX_TRACKED_PATHS),
    targetedUsernames: [...usernames].sort().slice(0, MAX_TRACKED_USERNAMES),
    targetedHosts: [...hosts].sort().slice(0, MAX_TRACKED_HOSTS),
    timeline: parseTimelineEntries(timelineRaw),
  };
}

@Injectable()
export class IpProfileService {
  private readonly logger = new Logger(IpProfileService.name);

  constructor(private readonly redis: RedisService) {}

  async recordBatchEvents(
    organizationId: string,
    hostId: string,
    events: readonly NormalizedEventFields[],
  ): Promise<Map<string, IpProfile>> {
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

    const profiles = new Map<string, IpProfile>();
    for (const [ip, ipEvents] of eventsByIp) {
      const profile = await this.updateIpProfile(organizationId, hostId, ip, ipEvents);
      profiles.set(ip, profile);
    }

    return profiles;
  }

  async getProfile(organizationId: string, ip: string): Promise<IpProfile | null> {
    const client = this.redis.getClient();
    if (!client) {
      return null;
    }

    const keys = getProfileKeys(organizationId, ip);
    try {
      const results = await client
        .multi()
        .hgetall(keys.base)
        .smembers(keys.layers)
        .smembers(keys.ports)
        .smembers(keys.paths)
        .smembers(keys.usernames)
        .smembers(keys.hosts)
        .lrange(keys.timeline, 0, MAX_TIMELINE_ENTRIES - 1)
        .exec();

      if (!results || results.length < 7) {
        return null;
      }

      const [hashRes, layersRes, portsRes, pathsRes, usernamesRes, hostsRes, timelineRes] = results;
      if (
        hashRes?.[0] ||
        layersRes?.[0] ||
        portsRes?.[0] ||
        pathsRes?.[0] ||
        usernamesRes?.[0] ||
        hostsRes?.[0] ||
        timelineRes?.[0]
      ) {
        return null;
      }

      return parseProfileFromRedisValues(
        organizationId,
        ip,
        (hashRes?.[1] as Record<string, string> | null) ?? {},
        (layersRes?.[1] as string[] | null) ?? [],
        (portsRes?.[1] as string[] | null) ?? [],
        (pathsRes?.[1] as string[] | null) ?? [],
        (usernamesRes?.[1] as string[] | null) ?? [],
        (hostsRes?.[1] as string[] | null) ?? [],
        (timelineRes?.[1] as string[] | null) ?? [],
      );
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
      // Non-fatal: IP profiles expire naturally within 1h.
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
  ): Promise<IpProfile> {
    const delta = buildBatchDelta(hostId, events);
    const client = this.redis.getClient();
    if (!client) {
      return buildFallbackProfile(organizationId, ip, delta);
    }

    const keys = getProfileKeys(organizationId, ip);
    try {
      const tx = client.multi();
      tx.hsetnx(keys.base, "first_seen_at", delta.firstSeenAt);
      tx.hset(keys.base, "last_seen_at", delta.lastSeenAt);
      tx.hincrby(keys.base, "total_events", delta.totalEvents);
      if (delta.counters.firewallBlocks > 0) {
        tx.hincrby(keys.base, "firewall_blocks", delta.counters.firewallBlocks);
      }
      if (delta.counters.http4xx > 0) {
        tx.hincrby(keys.base, "http_4xx", delta.counters.http4xx);
      }
      if (delta.counters.http5xx > 0) {
        tx.hincrby(keys.base, "http_5xx", delta.counters.http5xx);
      }
      if (delta.counters.authFailures > 0) {
        tx.hincrby(keys.base, "auth_failures", delta.counters.authFailures);
      }
      if (delta.counters.authSuccesses > 0) {
        tx.hincrby(keys.base, "auth_successes", delta.counters.authSuccesses);
      }
      if (delta.counters.appErrors > 0) {
        tx.hincrby(keys.base, "app_errors", delta.counters.appErrors);
      }
      tx.expire(keys.base, IP_PROFILE_TTL_SECONDS);

      if (delta.layers.length > 0) {
        tx.sadd(keys.layers, ...delta.layers);
        tx.expire(keys.layers, IP_PROFILE_TTL_SECONDS);
      }
      if (delta.ports.length > 0) {
        tx.sadd(keys.ports, ...delta.ports);
        tx.expire(keys.ports, IP_PROFILE_TTL_SECONDS);
      }
      if (delta.paths.length > 0) {
        tx.sadd(keys.paths, ...delta.paths);
        tx.expire(keys.paths, IP_PROFILE_TTL_SECONDS);
      }
      if (delta.usernames.length > 0) {
        tx.sadd(keys.usernames, ...delta.usernames);
        tx.expire(keys.usernames, IP_PROFILE_TTL_SECONDS);
      }
      if (delta.hosts.length > 0) {
        tx.sadd(keys.hosts, ...delta.hosts);
        tx.expire(keys.hosts, IP_PROFILE_TTL_SECONDS);
      }
      if (delta.timeline.length > 0) {
        tx.lpush(keys.timeline, ...delta.timeline.map((entry) => JSON.stringify(entry)));
        tx.ltrim(keys.timeline, 0, MAX_TIMELINE_ENTRIES - 1);
        tx.expire(keys.timeline, IP_PROFILE_TTL_SECONDS);
      }

      // Read back the exact post-update snapshot inside the same MULTI/EXEC transaction.
      tx.hgetall(keys.base);
      tx.smembers(keys.layers);
      tx.smembers(keys.ports);
      tx.smembers(keys.paths);
      tx.smembers(keys.usernames);
      tx.smembers(keys.hosts);
      tx.lrange(keys.timeline, 0, MAX_TIMELINE_ENTRIES - 1);

      const results = await tx.exec();
      if (!results || results.length < 7) {
        return buildFallbackProfile(organizationId, ip, delta);
      }

      const tail = results.slice(-7);
      const [hashRes, layersRes, portsRes, pathsRes, usernamesRes, hostsRes, timelineRes] = tail;
      if (
        hashRes?.[0] ||
        layersRes?.[0] ||
        portsRes?.[0] ||
        pathsRes?.[0] ||
        usernamesRes?.[0] ||
        hostsRes?.[0] ||
        timelineRes?.[0]
      ) {
        return buildFallbackProfile(organizationId, ip, delta);
      }

      const profile = parseProfileFromRedisValues(
        organizationId,
        ip,
        (hashRes?.[1] as Record<string, string> | null) ?? {},
        (layersRes?.[1] as string[] | null) ?? [],
        (portsRes?.[1] as string[] | null) ?? [],
        (pathsRes?.[1] as string[] | null) ?? [],
        (usernamesRes?.[1] as string[] | null) ?? [],
        (hostsRes?.[1] as string[] | null) ?? [],
        (timelineRes?.[1] as string[] | null) ?? [],
      );
      return profile ?? buildFallbackProfile(organizationId, ip, delta);
    } catch (error) {
      this.logger.warn(
        `Redis IP profile update failed for ${ip}, falling back to in-batch profile: ${error instanceof Error ? error.message : String(error)}`,
      );
      return buildFallbackProfile(organizationId, ip, delta);
    }
  }
}
