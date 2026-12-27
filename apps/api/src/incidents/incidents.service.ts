import { ForbiddenException, Injectable, NotFoundException, Optional } from "@nestjs/common";
import { and, asc, desc, eq, inArray, type SQL, sql } from "drizzle-orm";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import {
  type RuleAssessment,
  severityFromRiskScore,
  type ThreatAssessment,
} from "../correlation/fallback-scorer.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import type { IpProfile } from "../correlation/ip-profile.types.js";
import { type CombinedAssessment, incidentFlaggedBy } from "../correlation/model-score.js";
import { DatabaseService, type DrizzleDbClient } from "../database/database.service.js";
import {
  type IncidentRow,
  incidents,
  type IncidentSeverity,
  type IncidentStatus,
  type NormalizedLogRow,
} from "../database/schema.js";
import { LogsService } from "../logs/logs.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";

export interface ListIncidentsFilter {
  readonly status?: IncidentStatus;
  readonly severity?: IncidentSeverity;
  readonly attackerIp?: string;
  readonly limit: number;
  readonly offset: number;
}

export interface IncidentDetailResponse {
  readonly incident: IncidentRow;
  readonly recentLogs: NormalizedLogRow[];
  readonly ipProfile: IpProfile | null;
}

export interface NarrativeRequest {
  /** Whether the AI service was asked for an LLM narrative (`needsLlmNarrative`). */
  readonly narrativeRequested: boolean;
}

export interface CorrelateIncidentInput {
  readonly organizationId: string;
  readonly attackerIp: string;
  readonly profile: IpProfile;
  readonly assessment: CombinedAssessment & NarrativeRequest;
  readonly logIds: readonly string[];
  readonly batchEventCount: number;
}

export interface CorrelateIncidentResult {
  readonly incident: IncidentRow;
  readonly created: boolean;
}

const ACTIVE_INCIDENT_STATUSES: readonly IncidentStatus[] = ["open", "mitigated"];
const READ_ONLY_ROLES = new Set<string>(["viewer"]);
const SEVERITY_RANK: Readonly<Record<IncidentSeverity, number>> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

function unionStrings(existing: readonly string[], incoming: readonly string[]): string[] {
  const seen = new Set<string>(existing);
  for (const item of incoming) {
    seen.add(item);
  }
  return [...seen];
}

function higherSeverity(a: IncidentSeverity, b: IncidentSeverity): IncidentSeverity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

function higherScore(a: number | null, b: number | null): number | null {
  return a === null || b === null ? (a ?? b) : Math.max(a, b);
}

/**
 * Decides whether a new assessment's title/storyline/remediation replaces the incident's
 * current narrative. `analysis_source` follows the narrative, so it always names who
 * wrote what the analyst sees. `flagged_by` names what scored the incident.
 *
 * An LLM-written narrative (`ai_stage2`) is only displaced by another LLM narrative, or by a
 * template when a new one was requested and the LLM failed. The next batch then asks again.
 */
export function shouldReplaceIncidentNarrative(
  existing: Pick<IncidentRow, "aiStoryline" | "analysisSource" | "riskScore">,
  assessment: Pick<ThreatAssessment, "analysisSource" | "riskScore"> & NarrativeRequest,
): boolean {
  if (!existing.aiStoryline || assessment.analysisSource === "ai_stage2") {
    return true;
  }
  if (existing.analysisSource === "ai_stage2") {
    return assessment.narrativeRequested;
  }
  return (
    assessment.analysisSource !== "heuristic_fallback" || assessment.riskScore >= existing.riskScore
  );
}

/** Before #53 the rules were the whole risk score. */
export function incidentRuleScore(incident: Pick<IncidentRow, "ruleScore" | "riskScore">): number {
  return incident.ruleScore ?? incident.riskScore;
}

/**
 * LLM calls are limited per day, and a busy attacker updates its incident hundreds of times. So
 * ask only when the incident has no LLM narrative yet, or when that one is out of date: the rules
 * reached a higher severity, or found a technique the incident doesn't list, such as a login
 * after a brute force.
 */
export function needsLlmNarrative(
  existing: IncidentRow | undefined,
  rules: Pick<RuleAssessment, "severity" | "mitreTechniques">,
): boolean {
  if (existing?.analysisSource !== "ai_stage2") {
    return true;
  }
  const rise =
    SEVERITY_RANK[rules.severity] -
    SEVERITY_RANK[severityFromRiskScore(incidentRuleScore(existing))];
  const newTechnique = rules.mitreTechniques.some((id) => !existing.mitreTechniques.includes(id));
  return rise > 0 || (rise === 0 && newTechnique);
}

function parseIsoOrNow(raw: string): Date {
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
}

@Injectable()
export class IncidentsService {
  constructor(
    private readonly database: DatabaseService,
    private readonly logs: LogsService,
    private readonly ipProfiles: IpProfileService,
    @Optional() private readonly realtimeBus?: RealtimeBusService,
  ) {}

  async correlateAndUpsertIncident(
    input: CorrelateIncidentInput,
  ): Promise<CorrelateIncidentResult> {
    const firstSeenAt = parseIsoOrNow(input.profile.firstSeenAt);
    const lastSeenAt = parseIsoOrNow(input.profile.lastSeenAt);

    // Ingest jobs run concurrently and several can carry the same attacker IP. The lock
    // serializes select-then-write per (org, IP), so they merge into one incident and each
    // merge reads the previous one's risk score and MITRE arrays.
    const { incident, created } = await this.database.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT pg_advisory_xact_lock(hashtext(${input.organizationId}), hashtext(${input.attackerIp}))`,
      );

      const [existing] = await tx
        .select()
        .from(incidents)
        .where(
          and(
            eq(incidents.organizationId, input.organizationId),
            eq(incidents.attackerIp, input.attackerIp),
            inArray(incidents.status, [...ACTIVE_INCIDENT_STATUSES]),
          ),
        )
        .orderBy(desc(incidents.lastSeenAt))
        .limit(1);

      if (existing) {
        const mergedRiskScore = Math.max(existing.riskScore, input.assessment.riskScore);
        const mergedSeverity = higherSeverity(
          higherSeverity(existing.severity, input.assessment.severity),
          severityFromRiskScore(mergedRiskScore),
        );
        const mergedRuleScore = Math.max(incidentRuleScore(existing), input.assessment.ruleScore);
        const modelFlagged =
          input.assessment.modelFlagged ||
          existing.flaggedBy === "model" ||
          existing.flaggedBy === "both";
        const shouldReplaceNarrative = shouldReplaceIncidentNarrative(existing, input.assessment);

        const [updated] = await tx
          .update(incidents)
          .set({
            riskScore: mergedRiskScore,
            severity: mergedSeverity,
            layersTouched: unionStrings(existing.layersTouched, input.profile.layersTouched),
            mitreTactics: unionStrings(existing.mitreTactics, input.assessment.mitreTactics),
            mitreTechniques: unionStrings(
              existing.mitreTechniques,
              input.assessment.mitreTechniques,
            ),
            title: shouldReplaceNarrative ? input.assessment.title : existing.title,
            aiStoryline:
              shouldReplaceNarrative && input.assessment.aiStoryline
                ? input.assessment.aiStoryline
                : existing.aiStoryline,
            remediationSteps:
              shouldReplaceNarrative && input.assessment.remediationSteps.length > 0
                ? input.assessment.remediationSteps
                : existing.remediationSteps,
            analysisSource: shouldReplaceNarrative
              ? input.assessment.analysisSource
              : existing.analysisSource,
            ruleScore: mergedRuleScore,
            modelScore: higherScore(existing.modelScore, input.assessment.modelScore),
            flaggedBy: incidentFlaggedBy(mergedRuleScore, modelFlagged),
            timelineDigest:
              input.profile.timeline.length > 0 ? input.profile.timeline : existing.timelineDigest,
            eventCount: sql`${incidents.eventCount} + ${input.batchEventCount}`,
            firstSeenAt: sql`LEAST(${incidents.firstSeenAt}, ${firstSeenAt})`,
            lastSeenAt: sql`GREATEST(${incidents.lastSeenAt}, ${lastSeenAt})`,
            updatedAt: sql`NOW()`,
          })
          .where(
            and(
              eq(incidents.id, existing.id),
              eq(incidents.organizationId, input.organizationId),
              inArray(incidents.status, [...ACTIVE_INCIDENT_STATUSES]),
            ),
          )
          .returning();

        if (updated) {
          return { incident: updated, created: false };
        }
        // An analyst resolved it after the select (status changes don't take the lock).
      }

      const [inserted] = await tx
        .insert(incidents)
        .values({
          organizationId: input.organizationId,
          attackerIp: input.attackerIp,
          status: "open",
          riskScore: input.assessment.riskScore,
          severity: input.assessment.severity,
          layersTouched: input.profile.layersTouched,
          mitreTactics: input.assessment.mitreTactics,
          mitreTechniques: input.assessment.mitreTechniques,
          title: input.assessment.title,
          aiStoryline: input.assessment.aiStoryline,
          remediationSteps: input.assessment.remediationSteps,
          analysisSource: input.assessment.analysisSource,
          ruleScore: input.assessment.ruleScore,
          modelScore: input.assessment.modelScore,
          flaggedBy: incidentFlaggedBy(input.assessment.ruleScore, input.assessment.modelFlagged),
          timelineDigest: input.profile.timeline,
          eventCount: input.batchEventCount,
          firstSeenAt,
          lastSeenAt,
        })
        .returning();

      if (!inserted) {
        throw new Error(`Failed to insert incident for "${input.attackerIp}"`);
      }
      return { incident: inserted, created: true };
    });

    await this.logs.linkToIncident(input.organizationId, incident.id, input.logIds);

    await this.realtimeBus?.publish({
      type: "incident:upserted",
      organizationId: input.organizationId,
      created,
      incident,
    });

    return { incident, created };
  }

  /** The incident that the next batch of each address would update. */
  async findActiveByIp(
    organizationId: string,
    attackerIps: readonly string[],
  ): Promise<Map<string, IncidentRow>> {
    if (attackerIps.length === 0) {
      return new Map();
    }
    const rows = await this.database.db
      .select()
      .from(incidents)
      .where(
        and(
          eq(incidents.organizationId, organizationId),
          inArray(incidents.attackerIp, [...attackerIps]),
          inArray(incidents.status, [...ACTIVE_INCIDENT_STATUSES]),
        ),
      )
      .orderBy(asc(incidents.lastSeenAt));
    return new Map(rows.map((row) => [row.attackerIp, row]));
  }

  async list(organizationId: string, filter: ListIncidentsFilter): Promise<IncidentRow[]> {
    const conditions: SQL[] = [eq(incidents.organizationId, organizationId)];
    if (filter.status) {
      conditions.push(eq(incidents.status, filter.status));
    }
    if (filter.severity) {
      conditions.push(eq(incidents.severity, filter.severity));
    }
    if (filter.attackerIp) {
      conditions.push(eq(incidents.attackerIp, filter.attackerIp));
    }

    return this.database.db
      .select()
      .from(incidents)
      .where(and(...conditions))
      .orderBy(desc(incidents.riskScore), desc(incidents.lastSeenAt))
      .limit(filter.limit)
      .offset(filter.offset);
  }

  async getById(organizationId: string, id: string): Promise<IncidentDetailResponse> {
    const [incident] = await this.database.db
      .select()
      .from(incidents)
      .where(and(eq(incidents.id, id), eq(incidents.organizationId, organizationId)))
      .limit(1);

    if (!incident) {
      throw new NotFoundException("Incident not found");
    }

    const [recentLogs, ipProfile] = await Promise.all([
      this.logs.listRecentForIncident(organizationId, incident.id, 50),
      this.ipProfiles.getProfile(organizationId, incident.attackerIp),
    ]);

    return { incident, recentLogs, ipProfile };
  }

  async updateStatus(
    auth: VerifiedUserAuth,
    id: string,
    status: IncidentStatus,
  ): Promise<IncidentRow> {
    if (READ_ONLY_ROLES.has(auth.role)) {
      throw new ForbiddenException("Viewers cannot modify incident status");
    }

    const isResolved = status === "resolved" || status === "false_positive";

    const [updated] = await this.database.db
      .update(incidents)
      .set({
        status,
        resolvedAt: isResolved ? sql`COALESCE(${incidents.resolvedAt}, NOW())` : null,
        resolvedBy: isResolved ? auth.userId : null,
        updatedAt: sql`NOW()`,
      })
      .where(and(eq(incidents.id, id), eq(incidents.organizationId, auth.organizationId)))
      .returning();

    if (!updated) {
      throw new NotFoundException("Incident not found");
    }

    await this.realtimeBus?.publish({
      type: "incident:upserted",
      organizationId: auth.organizationId,
      created: false,
      incident: updated,
    });

    return updated;
  }

  async markMitigatedIfOpen(organizationId: string, id: string): Promise<IncidentRow | null> {
    return this.transitionStatus(organizationId, id, "open", "mitigated");
  }

  /**
   * Called when a timed block expires: the IP is reachable again, so the incident is active
   * again and new activity may auto-block it. An operator's manual unblock does not call this.
   */
  async reopenIfMitigated(organizationId: string, id: string): Promise<IncidentRow | null> {
    return this.transitionStatus(organizationId, id, "mitigated", "open");
  }

  private async transitionStatus(
    organizationId: string,
    id: string,
    from: IncidentStatus,
    to: IncidentStatus,
  ): Promise<IncidentRow | null> {
    const [updated] = await this.database.db
      .update(incidents)
      .set({ status: to, updatedAt: sql`NOW()` })
      .where(
        and(
          eq(incidents.id, id),
          eq(incidents.organizationId, organizationId),
          eq(incidents.status, from),
        ),
      )
      .returning();

    if (!updated) {
      return null;
    }

    await this.realtimeBus?.publish({
      type: "incident:upserted",
      organizationId,
      created: false,
      incident: updated,
    });

    return updated;
  }

  async deleteAllForOrganization(
    organizationId: string,
    db: DrizzleDbClient = this.database.db,
  ): Promise<number> {
    const deleted = await db
      .delete(incidents)
      .where(eq(incidents.organizationId, organizationId))
      .returning({ id: incidents.id });
    return deleted.length;
  }
}
