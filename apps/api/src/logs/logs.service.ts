import { encodeLogsCursor, type LogsCursor } from "@cyberledger/contracts";
import { Injectable } from "@nestjs/common";
import {
  and,
  asc,
  desc,
  eq,
  getTableColumns,
  gte,
  ilike,
  inArray,
  lte,
  or,
  type SQL,
  sql,
} from "drizzle-orm";

import { DatabaseService, type DrizzleDbClient } from "../database/database.service.js";
import {
  type LogSourceLayer,
  type NewNormalizedLogRow,
  type NormalizedLogRow,
  normalizedLogs,
} from "../database/schema.js";

export interface InsertedLogSummary {
  readonly id: string;
  readonly srcIp: string | null;
}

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
  /** Keyset position: only rows strictly after it in `(timestamp DESC, id DESC)` order. */
  readonly cursor?: LogsCursor;
}

export interface ListLogsResponse {
  readonly logs: NormalizedLogRow[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  /** Cursor for the page after this one, or `null` when this is the last page. */
  readonly nextCursor: string | null;
}

/** `timestamp` as UTC ISO-8601 with Postgres' full microsecond precision (JS Dates keep only ms). */
const cursorTimestamp = sql<string>`to_char(${normalizedLogs.timestamp} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

/**
 * A stored log as replay needs it: every column except `raw_data` (unused by profiles and
 * scoring, and the bulk of a row), plus the batch key and whether the batch is in range.
 */
export interface ReplayLogRow extends Omit<NormalizedLogRow, "rawData"> {
  /** `ingested_at` as UTC ISO-8601 with microseconds. Every row of one insert shares it. */
  readonly ingestedAtKey: string;
  /** `ingested_at >= since`: false for warm-up rows that only fill the window. */
  readonly inRange: boolean;
}

export interface ReplayLogsRange {
  /** Inclusive start on `ingested_at`, as sent by the client (ISO-8601, up to microseconds). */
  readonly since: string;
  /** Inclusive end on `ingested_at`. */
  readonly until: string;
  /** How far before `since` to start reading, so the first window is already full. */
  readonly warmupMs: number;
  readonly pageSize: number;
}

const ingestedAtKey = sql<string>`to_char(${normalizedLogs.ingestedAt} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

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

    // `total` counts the whole filtered range, so the keyset condition only narrows the page query.
    const countWhere = and(...conditions);
    const pageWhere = filter.cursor
      ? and(
          countWhere,
          // The plain `<=` lets Postgres range-scan the (organization_id, timestamp) index.
          sql`${normalizedLogs.timestamp} <= ${filter.cursor.timestamp}::timestamptz`,
          sql`(${normalizedLogs.timestamp}, ${normalizedLogs.id}) < (${filter.cursor.timestamp}::timestamptz, ${filter.cursor.id}::uuid)`,
        )
      : countWhere;

    const [pageRows, countRows] = await Promise.all([
      this.database.db
        .select({ ...getTableColumns(normalizedLogs), cursorTimestamp })
        .from(normalizedLogs)
        .where(pageWhere)
        .orderBy(desc(normalizedLogs.timestamp), desc(normalizedLogs.id))
        // One extra row tells us whether another page exists without a second query.
        .limit(filter.limit + 1)
        .offset(filter.offset),
      this.database.db
        .select({ total: sql<number>`count(*)::int` })
        .from(normalizedLogs)
        .where(countWhere),
    ]);

    const hasMore = pageRows.length > filter.limit;
    const page = hasMore ? pageRows.slice(0, filter.limit) : pageRows;
    const last = page.at(-1);
    const logs = page.map(({ cursorTimestamp: _cursor, ...row }) => row);

    return {
      logs,
      total: countRows[0]?.total ?? logs.length,
      limit: filter.limit,
      offset: filter.offset,
      nextCursor:
        hasMore && last ? encodeLogsCursor({ timestamp: last.cursorTimestamp, id: last.id }) : null,
    };
  }

  /**
   * Every log of an organization whose `ingested_at` is in `[since − warmup, until]`, in
   * `(ingested_at, id)` order, one page (a single keyset query) at a time. Uses the
   * `normalized_logs_org_ingested_idx` index, so each page costs `pageSize` rows whatever the
   * range. Rows of one ingest batch share `ingested_at` (one `INSERT` = one transaction, and
   * `now()` is the transaction start) and are numbered in insert order by `uuidv7()`.
   */
  async *iterateForReplay(
    organizationId: string,
    range: ReplayLogsRange,
  ): AsyncGenerator<ReplayLogRow[], void, undefined> {
    const { rawData: _rawData, ...columns } = getTableColumns(normalizedLogs);
    const warmupFrom = sql`${range.since}::timestamptz - (${range.warmupMs} * interval '1 millisecond')`;
    let after: { readonly key: string; readonly id: string } | null = null;
    for (;;) {
      const conditions: SQL[] = [
        eq(normalizedLogs.organizationId, organizationId),
        sql`${normalizedLogs.ingestedAt} >= ${warmupFrom}`,
        sql`${normalizedLogs.ingestedAt} <= ${range.until}::timestamptz`,
      ];
      if (after) {
        conditions.push(
          sql`(${normalizedLogs.ingestedAt}, ${normalizedLogs.id}) > (${after.key}::timestamptz, ${after.id}::uuid)`,
        );
      }
      const page: ReplayLogRow[] = await this.database.db
        .select({
          ...columns,
          ingestedAtKey,
          inRange: sql<boolean>`${normalizedLogs.ingestedAt} >= ${range.since}::timestamptz`,
        })
        .from(normalizedLogs)
        .where(and(...conditions))
        .orderBy(asc(normalizedLogs.ingestedAt), asc(normalizedLogs.id))
        .limit(range.pageSize);
      if (page.length > 0) {
        yield page;
      }
      const last = page.at(-1);
      if (!last || page.length < range.pageSize) {
        return;
      }
      after = { key: last.ingestedAtKey, id: last.id };
    }
  }

  async insertBatch(rows: readonly NewNormalizedLogRow[]): Promise<InsertedLogSummary[]> {
    if (rows.length === 0) {
      return [];
    }

    return this.database.db
      .insert(normalizedLogs)
      .values([...rows])
      .returning({ id: normalizedLogs.id, srcIp: normalizedLogs.srcIp });
  }

  async linkToIncident(
    organizationId: string,
    incidentId: string,
    logIds: readonly string[],
  ): Promise<void> {
    if (logIds.length === 0) {
      return;
    }

    await this.database.db
      .update(normalizedLogs)
      .set({ incidentId })
      .where(
        and(
          eq(normalizedLogs.organizationId, organizationId),
          inArray(normalizedLogs.id, [...logIds]),
        ),
      );
  }

  async listRecentForIncident(
    organizationId: string,
    incidentId: string,
    limit = 50,
  ): Promise<NormalizedLogRow[]> {
    return this.database.db
      .select()
      .from(normalizedLogs)
      .where(
        and(
          eq(normalizedLogs.organizationId, organizationId),
          eq(normalizedLogs.incidentId, incidentId),
        ),
      )
      .orderBy(desc(normalizedLogs.timestamp))
      .limit(limit);
  }

  async deleteAllForOrganization(
    organizationId: string,
    db: DrizzleDbClient = this.database.db,
  ): Promise<number> {
    const deleted = await db
      .delete(normalizedLogs)
      .where(eq(normalizedLogs.organizationId, organizationId))
      .returning({ id: normalizedLogs.id });
    return deleted.length;
  }
}
