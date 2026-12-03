import { Injectable } from "@nestjs/common";
import { eq, sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import {
  type CustomFieldMappings,
  hosts,
  type NewNormalizedLogRow,
  type NoiseFilterRules,
  normalizedLogs,
  organizationSettings,
} from "../database/schema.js";
import type { IngestBatchJobData } from "./ingest.schema.js";
import { shouldDropNormalizedLog } from "./normalizer/noise-filter.js";
import { normalizeEvent } from "./normalizer/parsers.js";

export interface IngestBatchResult {
  readonly hostId: string;
  readonly receivedCount: number;
  readonly droppedCount: number;
  readonly insertedCount: number;
}

interface EffectiveOrgIngestSettings {
  readonly customFieldMappings: CustomFieldMappings;
  readonly noiseFilterEnabled: boolean;
  readonly noiseFilterRules: NoiseFilterRules;
}

const DEFAULT_ORG_INGEST_SETTINGS: EffectiveOrgIngestSettings = {
  customFieldMappings: {},
  noiseFilterEnabled: true,
  noiseFilterRules: {},
};

@Injectable()
export class IngestProcessorService {
  constructor(private readonly database: DatabaseService) {}

  async processBatch(jobData: IngestBatchJobData): Promise<IngestBatchResult> {
    const receivedAt = new Date(jobData.receivedAt);
    const fallbackTimestamp = Number.isNaN(receivedAt.getTime()) ? new Date() : receivedAt;
    const settings = await this.loadOrgSettings(jobData.organizationId);

    let latestLogAt = fallbackTimestamp;
    const survivingEvents = [];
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

    if (survivingEvents.length > 0) {
      const rows: NewNormalizedLogRow[] = survivingEvents.map((event) => ({
        ...event,
        organizationId: jobData.organizationId,
        hostId,
        incidentId: null,
      }));
      await this.database.db.insert(normalizedLogs).values(rows);
    }

    return {
      hostId,
      receivedCount: jobData.events.length,
      droppedCount,
      insertedCount: survivingEvents.length,
    };
  }

  private async loadOrgSettings(organizationId: string): Promise<EffectiveOrgIngestSettings> {
    const [row] = await this.database.db
      .select({
        customFieldMappings: organizationSettings.customFieldMappings,
        noiseFilterEnabled: organizationSettings.noiseFilterEnabled,
        noiseFilterRules: organizationSettings.noiseFilterRules,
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
