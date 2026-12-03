import { Injectable } from "@nestjs/common";
import { and, desc, eq, gte, ilike, lte, or, type SQL, sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import { type LogSourceLayer, type NormalizedLogRow, normalizedLogs } from "../database/schema.js";

export interface ListLogsFilter {
  readonly sourceLayer?: LogSourceLayer;
  readonly srcIp?: string;
  readonly hostId?: string;
  readonly incidentId?: string;
  readonly outcome?: string;
  readonly search?: string;
  readonly from?: Date;
  readonly to?: Date;
  readonly limit: number;
  readonly offset: number;
}

export interface ListLogsResponse {
  readonly logs: NormalizedLogRow[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

function escapeIlikePattern(raw: string): string {
  return raw.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

@Injectable()
export class LogsService {
  constructor(private readonly database: DatabaseService) {}

  async list(organizationId: string, filter: ListLogsFilter): Promise<ListLogsResponse> {
    const conditions: SQL[] = [eq(normalizedLogs.organizationId, organizationId)];

    if (filter.sourceLayer) {
      conditions.push(eq(normalizedLogs.sourceLayer, filter.sourceLayer));
    }
    if (filter.srcIp) {
      conditions.push(eq(normalizedLogs.srcIp, filter.srcIp));
    }
    if (filter.hostId) {
      conditions.push(eq(normalizedLogs.hostId, filter.hostId));
    }
    if (filter.incidentId) {
      conditions.push(eq(normalizedLogs.incidentId, filter.incidentId));
    }
    if (filter.outcome) {
      conditions.push(eq(normalizedLogs.outcome, filter.outcome));
    }
    if (filter.from) {
      conditions.push(gte(normalizedLogs.timestamp, filter.from));
    }
    if (filter.to) {
      conditions.push(lte(normalizedLogs.timestamp, filter.to));
    }
    if (filter.search) {
      const pattern = `%${escapeIlikePattern(filter.search)}%`;
      const searchCondition = or(
        ilike(normalizedLogs.rawMessage, pattern),
        ilike(normalizedLogs.endpoint, pattern),
        ilike(normalizedLogs.serviceName, pattern),
        ilike(normalizedLogs.username, pattern),
        ilike(normalizedLogs.action, pattern),
      );
      if (searchCondition) {
        conditions.push(searchCondition);
      }
    }

    const whereClause = and(...conditions);

    const [rows, countRows] = await Promise.all([
      this.database.db
        .select()
        .from(normalizedLogs)
        .where(whereClause)
        .orderBy(desc(normalizedLogs.timestamp), desc(normalizedLogs.id))
        .limit(filter.limit)
        .offset(filter.offset),
      this.database.db
        .select({ total: sql<number>`count(*)::int` })
        .from(normalizedLogs)
        .where(whereClause),
    ]);

    return {
      logs: rows,
      total: countRows[0]?.total ?? rows.length,
      limit: filter.limit,
      offset: filter.offset,
    };
  }
}
