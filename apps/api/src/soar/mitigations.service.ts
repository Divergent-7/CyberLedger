import { ConflictException, ForbiddenException, Injectable, Logger } from "@nestjs/common";
import { and, asc, desc, eq, gt, inArray, isNull, or, type SQL, sql } from "drizzle-orm";

import { AllowlistsService } from "../allowlists/allowlists.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { DatabaseService, type DrizzleDbClient } from "../database/database.service.js";
import {
  mitigationDeliveries,
  type MitigationDeliveryRow,
  type MitigationRow,
  mitigations,
} from "../database/schema.js";
import { HostsService } from "../hosts/hosts.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import { SettingsService } from "../settings/settings.service.js";
import { type AutoUnblockJobData, SoarQueueService } from "./soar.queue.js";

const READ_ONLY_ROLES = new Set<string>(["viewer"]);

export interface CreateBlockInput {
  readonly targetIp: string;
  readonly incidentId?: string | null;
  readonly durationMinutes?: number | null;
}

export interface CreateUnblockInput {
  readonly targetIp: string;
  readonly incidentId?: string | null;
}

export interface AutoBlockInput {
  readonly organizationId: string;
  readonly incidentId: string;
  readonly targetIp: string;
  readonly durationMinutes: number;
}

export type AutoBlockResult =
  | {
      readonly blocked: true;
      readonly mitigation: MitigationRow;
      readonly deliveries: MitigationDeliveryRow[];
    }
  | { readonly blocked: false; readonly reason: "allowlisted" | "already_blocked" };

export interface MitigationWithDeliveries {
  readonly mitigation: MitigationRow;
  readonly deliveries: MitigationDeliveryRow[];
}

export interface PendingHostDelivery {
  readonly delivery: MitigationDeliveryRow;
  readonly mitigation: MitigationRow;
}

export interface ListMitigationsFilter {
  readonly targetIp?: string;
  readonly action?: MitigationRow["action"];
  readonly limit: number;
  readonly offset: number;
}

interface RawDeliveryRow {
  readonly id: string;
  readonly mitigation_id: string;
  readonly host_id: string;
  readonly status: MitigationDeliveryRow["status"];
  readonly error_message: string | null;
  readonly applied_at: Date | string | null;
  readonly updated_at: Date | string;
}

function mapRawDeliveryRow(row: RawDeliveryRow): MitigationDeliveryRow {
  return {
    id: row.id,
    mitigationId: row.mitigation_id,
    hostId: row.host_id,
    status: row.status,
    errorMessage: row.error_message,
    appliedAt: row.applied_at ? new Date(row.applied_at) : null,
    updatedAt: new Date(row.updated_at),
  };
}

function assertCanExecuteMitigation(auth: VerifiedUserAuth): void {
  if (READ_ONLY_ROLES.has(auth.role)) {
    throw new ForbiddenException("Viewers cannot execute firewall mitigations");
  }
}

@Injectable()
export class MitigationsService {
  private readonly logger = new Logger(MitigationsService.name);

  constructor(
    private readonly database: DatabaseService,
    private readonly allowlists: AllowlistsService,
    private readonly hosts: HostsService,
    private readonly incidents: IncidentsService,
    private readonly settings: SettingsService,
    private readonly soarQueue: SoarQueueService,
    private readonly realtimeBus: RealtimeBusService,
  ) {}

  async createManualBlock(
    auth: VerifiedUserAuth,
    input: CreateBlockInput,
  ): Promise<MitigationWithDeliveries> {
    assertCanExecuteMitigation(auth);

    const allowlistMatch = await this.allowlists.findMatchingAllowlist(
      auth.organizationId,
      input.targetIp,
    );
    if (allowlistMatch) {
      throw new ConflictException(
        `Target IP ${input.targetIp} is protected by allowlist "${allowlistMatch.label}" (${allowlistMatch.cidr})`,
      );
    }

    const durationMinutes =
      input.durationMinutes === undefined
        ? (await this.settings.get(auth.organizationId)).defaultBlockDurationMin
        : input.durationMinutes;

    return this.executeBlock({
      organizationId: auth.organizationId,
      targetIp: input.targetIp,
      incidentId: input.incidentId ?? null,
      triggerSource: "manual_operator",
      durationMinutes,
      triggeredBy: auth.userId,
    });
  }

  async triggerAutoBlock(input: AutoBlockInput): Promise<AutoBlockResult> {
    const allowlistMatch = await this.allowlists.findMatchingAllowlist(
      input.organizationId,
      input.targetIp,
    );
    if (allowlistMatch) {
      this.logger.warn(
        `Skipping auto-SOAR block for allowlisted IP ${input.targetIp} (matched ${allowlistMatch.cidr})`,
      );
      return { blocked: false, reason: "allowlisted" };
    }

    const activeBlock = await this.hasActiveBlock(input.organizationId, input.targetIp);
    if (activeBlock) {
      return { blocked: false, reason: "already_blocked" };
    }

    const created = await this.executeBlock({
      organizationId: input.organizationId,
      targetIp: input.targetIp,
      incidentId: input.incidentId,
      triggerSource: "auto_soar",
      durationMinutes: input.durationMinutes,
      triggeredBy: null,
    });

    return {
      blocked: true,
      mitigation: created.mitigation,
      deliveries: created.deliveries,
    };
  }

  async createManualUnblock(
    auth: VerifiedUserAuth,
    input: CreateUnblockInput,
  ): Promise<MitigationWithDeliveries> {
    assertCanExecuteMitigation(auth);

    return this.executeUnblock({
      organizationId: auth.organizationId,
      targetIp: input.targetIp,
      incidentId: input.incidentId ?? null,
      triggerSource: "manual_operator",
      triggeredBy: auth.userId,
    });
  }

  async processAutoUnblock(job: AutoUnblockJobData): Promise<MitigationWithDeliveries | null> {
    const [latestForIp] = await this.database.db
      .select()
      .from(mitigations)
      .where(
        and(
          eq(mitigations.organizationId, job.organizationId),
          eq(mitigations.targetIp, job.targetIp),
        ),
      )
      .orderBy(desc(mitigations.createdAt))
      .limit(1);

    // If the IP was already unblocked or re-blocked by a newer mitigation, do not clobber it.
    if (!latestForIp || latestForIp.id !== job.mitigationId || latestForIp.action !== "block") {
      return null;
    }

    return this.executeUnblock({
      organizationId: job.organizationId,
      targetIp: job.targetIp,
      incidentId: job.incidentId,
      triggerSource: "auto_expiry",
      triggeredBy: null,
    });
  }

  async list(
    organizationId: string,
    filter: ListMitigationsFilter,
  ): Promise<MitigationWithDeliveries[]> {
    const conditions: SQL[] = [eq(mitigations.organizationId, organizationId)];
    if (filter.targetIp) {
      conditions.push(eq(mitigations.targetIp, filter.targetIp));
    }
    if (filter.action) {
      conditions.push(eq(mitigations.action, filter.action));
    }

    const rows = await this.database.db
      .select()
      .from(mitigations)
      .where(and(...conditions))
      .orderBy(desc(mitigations.createdAt))
      .limit(filter.limit)
      .offset(filter.offset);

    if (rows.length === 0) {
      return [];
    }

    const deliveryRows = await this.database.db
      .select()
      .from(mitigationDeliveries)
      .where(
        inArray(
          mitigationDeliveries.mitigationId,
          rows.map((row) => row.id),
        ),
      );

    const deliveriesByMitigation = new Map<string, MitigationDeliveryRow[]>();
    for (const delivery of deliveryRows) {
      const list = deliveriesByMitigation.get(delivery.mitigationId);
      if (list) {
        list.push(delivery);
      } else {
        deliveriesByMitigation.set(delivery.mitigationId, [delivery]);
      }
    }

    return rows.map((mitigation) => ({
      mitigation,
      deliveries: deliveriesByMitigation.get(mitigation.id) ?? [],
    }));
  }

  async getPendingDeliveriesForHost(
    organizationId: string,
    hostId: string,
  ): Promise<PendingHostDelivery[]> {
    const rows = await this.database.db
      .select({
        delivery: mitigationDeliveries,
        mitigation: mitigations,
      })
      .from(mitigationDeliveries)
      .innerJoin(mitigations, eq(mitigationDeliveries.mitigationId, mitigations.id))
      .where(
        and(
          eq(mitigationDeliveries.hostId, hostId),
          eq(mitigationDeliveries.status, "pending"),
          eq(mitigations.organizationId, organizationId),
        ),
      )
      .orderBy(asc(mitigations.createdAt));

    return rows;
  }

  async recordDeliveryOutcome(
    organizationId: string,
    hostId: string,
    mitigationId: string,
    outcome: { status: "applied" | "failed"; errorMessage?: string | null },
  ): Promise<MitigationDeliveryRow | null> {
    const [updated] = await this.database.db
      .update(mitigationDeliveries)
      .set({
        status: outcome.status,
        errorMessage: outcome.status === "failed" ? (outcome.errorMessage ?? "Agent error") : null,
        appliedAt: outcome.status === "applied" ? sql`NOW()` : null,
        updatedAt: sql`NOW()`,
      })
      .where(
        and(
          eq(mitigationDeliveries.mitigationId, mitigationId),
          eq(mitigationDeliveries.hostId, hostId),
          sql`EXISTS (SELECT 1 FROM ${mitigations} WHERE ${mitigations.id} = ${mitigationDeliveries.mitigationId} AND ${mitigations.organizationId} = ${organizationId})`,
        ),
      )
      .returning();

    if (!updated) {
      return null;
    }

    await this.realtimeBus.publish({
      type: "mitigation:delivery_updated",
      organizationId,
      delivery: updated,
    });

    return updated;
  }

  async deleteAllForOrganization(
    organizationId: string,
    db: DrizzleDbClient = this.database.db,
  ): Promise<number> {
    const deleted = await db
      .delete(mitigations)
      .where(eq(mitigations.organizationId, organizationId))
      .returning({ id: mitigations.id });
    return deleted.length;
  }

  private async executeBlock(params: {
    organizationId: string;
    targetIp: string;
    incidentId: string | null;
    triggerSource: "auto_soar" | "manual_operator";
    durationMinutes: number | null;
    triggeredBy: string | null;
  }): Promise<MitigationWithDeliveries> {
    const expiresAt =
      params.durationMinutes !== null
        ? new Date(Date.now() + params.durationMinutes * 60_000)
        : null;

    const [mitigation] = await this.database.db
      .insert(mitigations)
      .values({
        organizationId: params.organizationId,
        incidentId: params.incidentId,
        targetIp: params.targetIp,
        action: "block",
        triggerSource: params.triggerSource,
        durationMinutes: params.durationMinutes,
        expiresAt,
        triggeredBy: params.triggeredBy,
      })
      .returning();

    if (!mitigation) {
      throw new Error(`Failed to insert block mitigation for ${params.targetIp}`);
    }

    const deliveries = await this.fanOutDeliveriesToAllOrgHosts(
      params.organizationId,
      mitigation.id,
    );

    if (params.incidentId) {
      await this.incidents.markMitigatedIfOpen(params.organizationId, params.incidentId);
    }

    if (expiresAt) {
      await this.soarQueue.scheduleAutoUnblock(
        {
          organizationId: params.organizationId,
          mitigationId: mitigation.id,
          targetIp: params.targetIp,
          incidentId: params.incidentId,
        },
        expiresAt,
      );
    }

    await this.realtimeBus.publish({
      type: "mitigation:created",
      organizationId: params.organizationId,
      mitigation,
      deliveries,
    });

    return { mitigation, deliveries };
  }

  private async executeUnblock(params: {
    organizationId: string;
    targetIp: string;
    incidentId: string | null;
    triggerSource: "manual_operator" | "auto_expiry";
    triggeredBy: string | null;
  }): Promise<MitigationWithDeliveries> {
    const [mitigation] = await this.database.db
      .insert(mitigations)
      .values({
        organizationId: params.organizationId,
        incidentId: params.incidentId,
        targetIp: params.targetIp,
        action: "unblock",
        triggerSource: params.triggerSource,
        durationMinutes: null,
        expiresAt: null,
        triggeredBy: params.triggeredBy,
      })
      .returning();

    if (!mitigation) {
      throw new Error(`Failed to insert unblock mitigation for ${params.targetIp}`);
    }

    const deliveries = await this.fanOutDeliveriesToAllOrgHosts(
      params.organizationId,
      mitigation.id,
    );

    if (params.triggerSource === "auto_expiry" && params.incidentId) {
      await this.incidents.reopenIfMitigated(params.organizationId, params.incidentId);
    }

    await this.realtimeBus.publish({
      type: "mitigation:created",
      organizationId: params.organizationId,
      mitigation,
      deliveries,
    });

    return { mitigation, deliveries };
  }

  private async fanOutDeliveriesToAllOrgHosts(
    organizationId: string,
    mitigationId: string,
  ): Promise<MitigationDeliveryRow[]> {
    const orgHostIds = this.hosts.orgHostIdsSubquery(organizationId);
    const result = await this.database.db.execute(sql`
      INSERT INTO ${mitigationDeliveries} ("mitigation_id", "host_id", "status")
      SELECT ${mitigationId}, org_hosts."id", 'pending'
      FROM (${orgHostIds}) AS org_hosts
      ON CONFLICT ("mitigation_id", "host_id") DO NOTHING
      RETURNING "id", "mitigation_id", "host_id", "status", "error_message", "applied_at", "updated_at"
    `);

    return (Array.from(result) as RawDeliveryRow[]).map(mapRawDeliveryRow);
  }

  private async hasActiveBlock(organizationId: string, targetIp: string): Promise<boolean> {
    const [latest] = await this.database.db
      .select({
        action: mitigations.action,
        expiresAt: mitigations.expiresAt,
      })
      .from(mitigations)
      .where(
        and(
          eq(mitigations.organizationId, organizationId),
          eq(mitigations.targetIp, targetIp),
          or(isNull(mitigations.expiresAt), gt(mitigations.expiresAt, sql`NOW()`)),
        ),
      )
      .orderBy(desc(mitigations.createdAt))
      .limit(1);

    return latest?.action === "block";
  }
}
