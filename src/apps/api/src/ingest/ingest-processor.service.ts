import { Injectable } from "@nestjs/common";
import { eq, sql } from "drizzle-orm";

import { AiTriageService } from "../correlation/ai-triage.service.js";
import { INCIDENT_CREATION_THRESHOLD } from "../correlation/fallback-scorer.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import { DatabaseService } from "../database/database.service.js";
import {
  type CustomFieldMappings,
  hosts,
  type NewNormalizedLogRow,
  type NoiseFilterRules,
  normalizedLogs,
  organizationSettings,
} from "../database/schema.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import { MitigationsService } from "../soar/mitigations.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";
import { shouldDropNormalizedLog } from "./normalizer/noise-filter.js";
import { type NormalizedEventFields, normalizeEvent } from "./normalizer/parsers.js";

export interface IngestBatchResult {
  readonly hostId: string;
  readonly receivedCount: number;
  readonly droppedCount: number;
  readonly insertedCount: number;
  readonly correlatedIps: number;
  readonly incidentsTouched: string[];
  readonly autoBlockedIps: string[];
}

interface EffectiveOrgIngestSettings {
  readonly customFieldMappings: CustomFieldMappings;
  readonly noiseFilterEnabled: boolean;
  readonly noiseFilterRules: NoiseFilterRules;
  readonly autoBlockEnabled: boolean;
  readonly autoBlockThreshold: number;
  readonly defaultBlockDurationMin: number;
}

const DEFAULT_ORG_INGEST_SETTINGS: EffectiveOrgIngestSettings = {
  customFieldMappings: {},
  noiseFilterEnabled: true,
  noiseFilterRules: {},
  autoBlockEnabled: true,
  autoBlockThreshold: 90,
  defaultBlockDurationMin: 60,
};

@Injectable()
export class IngestProcessorService {
  constructor(
    private readonly database: DatabaseService,
    private readonly ipProfiles: IpProfileService,
    private readonly aiTriage: AiTriageService,
    private readonly incidents: IncidentsService,
    private readonly mitigations: MitigationsService,
    private readonly realtimeBus: RealtimeBusService,
  ) {}

  async processBatch(jobData: IngestBatchJobData): Promise<IngestBatchResult> {
    const receivedAt = new Date(jobData.receivedAt);
    const fallbackTimestamp = Number.isNaN(receivedAt.getTime()) ? new Date() : receivedAt;
    const settings = await this.loadOrgSettings(jobData.organizationId);

    let latestLogAt = fallbackTimestamp;
    const survivingEvents: NormalizedEventFields[] = [];
    let droppedCount = 0;

    for (const rawEvent of jobData.events) {
      const normalized = normalizeEvent(rawEvent, fallbackTimestamp, settings.customFieldMappings);
      if (normalized.timestamp.getTime() > latestLogAt.getTime()) {
        latestLogAt = normalized.timestamp;
      }

      if (
        shouldDropNormalizedLog(normalized, {
          enabled: settings.noiseFilterEnabled,
          rules: settings.noiseFilterRules,
        })
      ) {
        droppedCount += 1;
        continue;
      }

      survivingEvents.push(normalized);
    }

    const hostId = await this.upsertHost(jobData, latestLogAt);
    const incidentsTouched: string[] = [];
    const autoBlockedIps: string[] = [];
    let correlatedIps = 0;

    if (survivingEvents.length > 0) {
      const rows: NewNormalizedLogRow[] = survivingEvents.map((event) => ({
        ...event,
        organizationId: jobData.organizationId,
        hostId,
        incidentId: null,
      }));
      const insertedLogs = await this.database.db
        .insert(normalizedLogs)
        .values(rows)
        .returning({ id: normalizedLogs.id, srcIp: normalizedLogs.srcIp });

      if (insertedLogs.length > 0) {
        const now = new Date();
        const streamLogs = insertedLogs.slice(0, 50).map((inserted, idx) => {
          const row = rows[idx];
          return {
            id: inserted.id,
            organizationId: jobData.organizationId,
            hostId,
            incidentId: null,
            timestamp: row?.timestamp ?? now,
            ingestedAt: now,
            sourceLayer: row?.sourceLayer ?? "custom_app",
            serviceName: row?.serviceName ?? null,
            srcIp: inserted.srcIp ?? null,
            srcPort: row?.srcPort ?? null,
            dstIp: row?.dstIp ?? null,
            dstPort: row?.dstPort ?? null,
            username: row?.username ?? null,
            httpMethod: row?.httpMethod ?? null,
            endpoint: row?.endpoint ?? null,
            statusCode: row?.statusCode ?? null,
            action: row?.action ?? null,
            outcome: row?.outcome ?? null,
            severityInitial: row?.severityInitial ?? "info",
            rawMessage: row?.rawMessage ?? null,
            rawData: row?.rawData ?? null,
          };
        });
        await this.realtimeBus.publish({
          type: "logs:ingested",
          organizationId: jobData.organizationId,
          logs: streamLogs,
        });
      }

      const eventsByIp = new Map<string, NormalizedEventFields[]>();
      for (const event of survivingEvents) {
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

      const logIdsByIp = new Map<string, string[]>();
      for (const inserted of insertedLogs) {
        if (!inserted.srcIp) {
          continue;
        }
        const ids = logIdsByIp.get(inserted.srcIp);
        if (ids) {
          ids.push(inserted.id);
        } else {
          logIdsByIp.set(inserted.srcIp, [inserted.id]);
        }
      }

      const profiles = await this.ipProfiles.recordBatchEvents(
        jobData.organizationId,
        hostId,
        survivingEvents,
      );
      correlatedIps = profiles.size;

      for (const [ip, profile] of profiles) {
        const ipEvents = eventsByIp.get(ip) ?? [];
        const assessment = await this.aiTriage.analyzeIp(
          jobData.organizationId,
          ip,
          profile,
          ipEvents,
        );

        if (assessment.riskScore >= INCIDENT_CREATION_THRESHOLD) {
          const { incident, created } = await this.incidents.correlateAndUpsertIncident({
            organizationId: jobData.organizationId,
            attackerIp: ip,
            profile,
            assessment,
            logIds: logIdsByIp.get(ip) ?? [],
            batchEventCount: ipEvents.length,
          });
          incidentsTouched.push(incident.id);

          await this.realtimeBus.publish({
            type: "incident:upserted",
            organizationId: jobData.organizationId,
            created,
            incident,
          });

          if (
            settings.autoBlockEnabled &&
            incident.riskScore >= settings.autoBlockThreshold &&
            incident.status === "open"
          ) {
            const autoResult = await this.mitigations.triggerAutoBlock({
              organizationId: jobData.organizationId,
              incidentId: incident.id,
              targetIp: ip,
              durationMinutes: settings.defaultBlockDurationMin,
            });
            if (autoResult.blocked) {
              autoBlockedIps.push(ip);
            }
          }
        }
      }
    }

    return {
      hostId,
      receivedCount: jobData.events.length,
      droppedCount,
      insertedCount: survivingEvents.length,
      correlatedIps,
      incidentsTouched,
      autoBlockedIps,
    };
  }

  private async loadOrgSettings(organizationId: string): Promise<EffectiveOrgIngestSettings> {
    const [row] = await this.database.db
      .select({
        customFieldMappings: organizationSettings.customFieldMappings,
        noiseFilterEnabled: organizationSettings.noiseFilterEnabled,
        noiseFilterRules: organizationSettings.noiseFilterRules,
        autoBlockEnabled: organizationSettings.autoBlockEnabled,
        autoBlockThreshold: organizationSettings.autoBlockThreshold,
        defaultBlockDurationMin: organizationSettings.defaultBlockDurationMin,
      })
      .from(organizationSettings)
      .where(eq(organizationSettings.organizationId, organizationId))
      .limit(1);

    if (!row) {
      return DEFAULT_ORG_INGEST_SETTINGS;
    }

    return {
      customFieldMappings: row.customFieldMappings,
      noiseFilterEnabled: row.noiseFilterEnabled,
      noiseFilterRules: row.noiseFilterRules,
      autoBlockEnabled: row.autoBlockEnabled,
      autoBlockThreshold: row.autoBlockThreshold,
      defaultBlockDurationMin: row.defaultBlockDurationMin,
    };
  }

  private async upsertHost(jobData: IngestBatchJobData, latestLogAt: Date): Promise<string> {
    const [host] = await this.database.db
      .insert(hosts)
      .values({
        organizationId: jobData.organizationId,
        hostKey: jobData.hostKey,
        hostname: jobData.hostname,
        ipAddress: jobData.hostIp,
        osInfo: jobData.osInfo,
        agentVersion: jobData.agentVersion,
        lastLogAt: latestLogAt,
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
      throw new Error(`Failed to upsert host "${jobData.hostKey}"`);
    }

    return host.id;
  }
}
