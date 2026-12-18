import { Injectable } from "@nestjs/common";

import { AiTriageService } from "../correlation/ai-triage.service.js";
import { INCIDENT_CREATION_THRESHOLD } from "../correlation/fallback-scorer.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import type { NewNormalizedLogRow } from "../database/schema.js";
import { HostsService } from "../hosts/hosts.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { LogsService } from "../logs/logs.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import { SettingsService } from "../settings/settings.service.js";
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

@Injectable()
export class IngestProcessorService {
  constructor(
    private readonly settings: SettingsService,
    private readonly hosts: HostsService,
    private readonly logs: LogsService,
    private readonly ipProfiles: IpProfileService,
    private readonly aiTriage: AiTriageService,
    private readonly incidents: IncidentsService,
    private readonly mitigations: MitigationsService,
    private readonly realtimeBus: RealtimeBusService,
  ) {}

  async processBatch(jobData: IngestBatchJobData): Promise<IngestBatchResult> {
    const receivedAt = new Date(jobData.receivedAt);
    const fallbackTimestamp = Number.isNaN(receivedAt.getTime()) ? new Date() : receivedAt;
    const settings = await this.settings.get(jobData.organizationId);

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

    const hostId = await this.hosts.upsertFromIngest({
      organizationId: jobData.organizationId,
      hostKey: jobData.hostKey,
      hostname: jobData.hostname,
      ipAddress: jobData.hostIp,
      osInfo: jobData.osInfo,
      agentVersion: jobData.agentVersion,
      lastLogAt: latestLogAt,
    });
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
      const insertedLogs = await this.logs.insertBatch(rows);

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
          const { incident } = await this.incidents.correlateAndUpsertIncident({
            organizationId: jobData.organizationId,
            attackerIp: ip,
            profile,
            assessment,
            logIds: logIdsByIp.get(ip) ?? [],
            batchEventCount: ipEvents.length,
          });
          incidentsTouched.push(incident.id);

          if (
            settings.autoBlockEnabled &&
            incident.riskScore >= settings.autoBlockThreshold &&
            (incident.status === "open" || incident.status === "mitigated")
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
}
