import { Injectable } from "@nestjs/common";
import { and, asc, desc, eq, type SQL, sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import { type HostRow, hosts } from "../database/schema.js";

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

@Injectable()
export class HostsService {
  constructor(private readonly database: DatabaseService) {}

  async listByOrganization(organizationId: string): Promise<HostRow[]> {
    return this.database.db
      .select()
      .from(hosts)
      .where(eq(hosts.organizationId, organizationId))
      .orderBy(asc(hosts.status), desc(hosts.lastSeenAt), asc(hosts.hostname));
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
