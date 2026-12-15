import { ForbiddenException, Injectable, NotFoundException } from "@nestjs/common";
import { and, asc, desc, eq, type SQL, sql } from "drizzle-orm";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { DatabaseService } from "../database/database.service.js";
import { type HostRow, hosts } from "../database/schema.js";

/**
 * Agents send Socket.io heartbeats every 30s. If no heartbeat has been recorded
 * within 2 minutes (e.g. abrupt server restart or host power loss), treat the
 * host as offline so decommissioned/crashed hosts never stay stuck "online".
 */
export const HOST_STALE_AFTER_MS = 120_000;

const HOST_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

export interface UpsertIngestHostInput {
  readonly organizationId: string;
  readonly hostKey?: string | null;
  readonly hostname: string;
  readonly ipAddress: string | null;
  readonly osInfo: string | null;
  readonly agentVersion: string | null;
  readonly lastLogAt: Date;
}

export interface RegisterAgentHostInput {
  readonly organizationId: string;
  readonly hostKey?: string | null;
  readonly hostname: string;
  readonly ipAddress: string | null;
  readonly osInfo: string | null;
  readonly agentVersion: string | null;
}

export interface RegisteredAgentHost {
  readonly id: string;
  readonly hostKey: string;
  readonly hostname: string;
}

export function normalizeHostKey(rawHostKey: string): string {
  return rawHostKey.trim().toLowerCase();
}

export function resolveEffectiveHostStatus(row: HostRow, nowMs: number = Date.now()): HostRow {
  if (row.status !== "online") {
    return row;
  }
  const lastSeenMs = row.lastSeenAt ? row.lastSeenAt.getTime() : Number.NaN;
  if (!Number.isFinite(lastSeenMs) || nowMs - lastSeenMs > HOST_STALE_AFTER_MS) {
    return { ...row, status: "offline" };
  }
  return row;
}

@Injectable()
export class HostsService {
  constructor(private readonly database: DatabaseService) {}

  async listByOrganization(organizationId: string): Promise<HostRow[]> {
    const rows = await this.database.db
      .select()
      .from(hosts)
      .where(eq(hosts.organizationId, organizationId))
      .orderBy(asc(hosts.status), desc(hosts.lastSeenAt), asc(hosts.hostname));

    const nowMs = Date.now();
    return rows
      .map((row) => resolveEffectiveHostStatus(row, nowMs))
      .sort((a, b) => {
        if (a.status !== b.status) {
          return a.status === "online" ? -1 : 1;
        }
        const aTime = a.lastSeenAt?.getTime() ?? 0;
        const bTime = b.lastSeenAt?.getTime() ?? 0;
        if (aTime !== bTime) {
          return bTime - aTime;
        }
        return a.hostname.localeCompare(b.hostname);
      });
  }

  async deleteHost(auth: VerifiedUserAuth, hostId: string): Promise<HostRow> {
    if (!HOST_ADMIN_ROLES.has(auth.role)) {
      throw new ForbiddenException("Only organization owners and admins can remove hosts");
    }

    const [deleted] = await this.database.db
      .delete(hosts)
      .where(and(eq(hosts.id, hostId), eq(hosts.organizationId, auth.organizationId)))
      .returning();

    if (!deleted) {
      throw new NotFoundException("Host not found");
    }

    return deleted;
  }

  async upsertFromIngest(input: UpsertIngestHostInput): Promise<string> {
    const canonicalHostKey = normalizeHostKey(input.hostKey ?? input.hostname);

    const [host] = await this.database.db
      .insert(hosts)
      .values({
        organizationId: input.organizationId,
        hostKey: canonicalHostKey,
        hostname: input.hostname,
        ipAddress: input.ipAddress,
        osInfo: input.osInfo,
        agentVersion: input.agentVersion,
        lastLogAt: input.lastLogAt,
      })
      .onConflictDoUpdate({
        target: [hosts.organizationId, hosts.hostKey],
        set: {
          hostname: sql`EXCLUDED.hostname`,
          ipAddress: sql`COALESCE(EXCLUDED.ip_address, ${hosts.ipAddress})`,
          osInfo: sql`COALESCE(EXCLUDED.os_info, ${hosts.osInfo})`,
          agentVersion: sql`COALESCE(EXCLUDED.agent_version, ${hosts.agentVersion})`,
          lastLogAt: sql`GREATEST(COALESCE(${hosts.lastLogAt}, EXCLUDED.last_log_at), EXCLUDED.last_log_at)`,
        },
      })
      .returning({ id: hosts.id });

    if (!host) {
      throw new Error(`Failed to upsert host "${canonicalHostKey}"`);
    }

    return host.id;
  }

  async registerAgentOnline(input: RegisterAgentHostInput): Promise<RegisteredAgentHost> {
    const canonicalHostKey = normalizeHostKey(input.hostKey ?? input.hostname);

    const [host] = await this.database.db
      .insert(hosts)
      .values({
        organizationId: input.organizationId,
        hostKey: canonicalHostKey,
        hostname: input.hostname,
        ipAddress: input.ipAddress,
        osInfo: input.osInfo,
        agentVersion: input.agentVersion,
        status: "online",
        lastSeenAt: sql`NOW()`,
      })
      .onConflictDoUpdate({
        target: [hosts.organizationId, hosts.hostKey],
        set: {
          hostname: sql`EXCLUDED.hostname`,
          ipAddress: sql`COALESCE(EXCLUDED.ip_address, ${hosts.ipAddress})`,
          osInfo: sql`COALESCE(EXCLUDED.os_info, ${hosts.osInfo})`,
          agentVersion: sql`COALESCE(EXCLUDED.agent_version, ${hosts.agentVersion})`,
          status: "online",
          lastSeenAt: sql`NOW()`,
        },
      })
      .returning({ id: hosts.id });

    if (!host) {
      throw new Error(`Failed to register host "${canonicalHostKey}"`);
    }

    return {
      id: host.id,
      hostKey: canonicalHostKey,
      hostname: input.hostname,
    };
  }

  async touchHeartbeat(organizationId: string, hostId: string): Promise<void> {
    await this.database.db
      .update(hosts)
      .set({ status: "online", lastSeenAt: sql`NOW()` })
      .where(and(eq(hosts.id, hostId), eq(hosts.organizationId, organizationId)));
  }

  async markOffline(organizationId: string, hostId: string): Promise<void> {
    await this.database.db
      .update(hosts)
      .set({ status: "offline", lastSeenAt: sql`NOW()` })
      .where(and(eq(hosts.id, hostId), eq(hosts.organizationId, organizationId)));
  }

  /**
   * Composable subquery selecting host IDs for an organization so dependent domains
   * (such as SOAR delivery fan-out) can stay a single atomic SQL statement without
   * importing or querying the `hosts` table directly.
   */
  orgHostIdsSubquery(organizationId: string): SQL {
    return sql`SELECT ${hosts.id} AS "id" FROM ${hosts} WHERE ${hosts.organizationId} = ${organizationId}`;
  }
}
