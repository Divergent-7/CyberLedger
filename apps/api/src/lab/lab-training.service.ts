/**
 * Builds the AI team's training table (#52) by replaying an organization's stored logs through
 * the production per-IP profile code.
 *
 * ## What it relies on
 *
 * - **Batches.** `IngestProcessorService` stores one ingest batch with a single multi-row
 *   `INSERT` (`LogsService.insertBatch`). `ingested_at` defaults to `now()`, which Postgres fixes
 *   at the start of the transaction, so every row of one batch shares the exact (microsecond)
 *   `ingested_at`, and two batches practically never do. Rows are grouped by `ingested_at`, then
 *   by `host_id`, so even a collision across hosts stays two batches. `id` is `uuidv7()`,
 *   monotonic within one insert, so `(ingested_at, id)` order is the order live processing saw.
 * - **Filtering.** `normalizeEvent` and the noise filter (`shouldDropNormalizedLog`) run before
 *   storage, and live profiles see exactly the stored survivors. Replay therefore applies no
 *   extra filtering: re-running the filter with today's settings would diverge from what live
 *   computed at the time.
 * - **Window clock.** Live passes `Date.now()` just after the insert; replay uses the batch's
 *   `ingested_at` (a few milliseconds earlier). Each event is placed by its own `timestamp`, as
 *   live does. The difference only matters for an event within milliseconds of a 5-minute
 *   bucket edge.
 * - **Warm-up.** Replay starts reading `IP_PROFILE_WINDOW_MS + IP_PROFILE_BUCKET_MS` (65 min)
 *   before `since`, which is exactly the oldest data any window at or after `since` can reach,
 *   so the first emitted snapshots match live. Warm-up batches update state but emit nothing.
 *
 * ## Limits
 *
 * Memory is bounded by one DB page, one batch (≤ 500 events per host) and the replay store,
 * which is pruned as time advances to the IPs active in the last ~65 minutes. Ordering means one
 * request is one sequential scan. A request stops at the first batch boundary after
 * `TIME_BUDGET_MS` and ends with `resumeSince`; the client re-requests from there (the 65-minute
 * warm-up is re-read, so resumed snapshots are identical). Known divergences from live: two
 * hosts' batches processed concurrently by different workers may have updated Redis in the
 * other order, and a host deleted since ingest has a null `host_id`.
 */
import type {
  LabTrainingEndLine,
  LabTrainingLine,
  LabTrainingMetaLine,
  LabTrainingRowLine,
} from "@cyberledger/contracts";
import { Injectable } from "@nestjs/common";

import { scoreProfileHeuristic } from "../correlation/fallback-scorer.js";
import {
  groupEventsByIp,
  IP_PROFILE_BUCKET_MS,
  IP_PROFILE_WINDOW_MS,
  IpProfileReplayStore,
} from "../correlation/ip-profile-window.js";
import { buildFeatureRow, FEATURE_NAMES } from "../correlation/profile-features.js";
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { LogsService, type ReplayLogRow } from "../logs/logs.service.js";

/** Reading this far before `since` fills the first window completely. */
export const LAB_REPLAY_WARMUP_MS = IP_PROFILE_WINDOW_MS + IP_PROFILE_BUCKET_MS;
/** Rows per keyset query. */
export const LAB_REPLAY_PAGE_SIZE = 2_000;
/** One response stops at the next batch boundary after this long, and asks to be resumed. */
export const LAB_REPLAY_TIME_BUDGET_MS = 4 * 60_000;
/** A host id for rows whose host was deleted after ingest (`host_id` is then null). */
const DELETED_HOST = "deleted-host";

export interface LabTrainingRange {
  readonly since: string;
  readonly until: string;
}

export interface LabTrainingOptions {
  readonly pageSize?: number;
  readonly timeBudgetMs?: number;
  readonly now?: () => number;
}

/** Every stored row of one `ingested_at`, split by host: one live ingest batch per host. */
interface PendingBatchGroup {
  readonly key: string;
  readonly inRange: boolean;
  readonly byHost: Map<string | null, NormalizedEventFields[]>;
}

function toEvent(row: ReplayLogRow): NormalizedEventFields {
  return {
    timestamp: row.timestamp,
    sourceLayer: row.sourceLayer,
    serviceName: row.serviceName,
    srcIp: row.srcIp,
    srcPort: row.srcPort,
    dstIp: row.dstIp,
    dstPort: row.dstPort,
    username: row.username,
    httpMethod: row.httpMethod,
    endpoint: row.endpoint,
    statusCode: row.statusCode,
    action: row.action,
    outcome: row.outcome,
    severityInitial: row.severityInitial,
    rawMessage: row.rawMessage,
    rawData: null,
  };
}

@Injectable()
export class LabTrainingService {
  constructor(private readonly logs: LogsService) {}

  /**
   * The training table as stream lines: one `meta`, a `row` per IP touched by each in-range
   * batch (in ingest order), then one `end`.
   */
  async *streamTrainingRows(
    organizationId: string,
    range: LabTrainingRange,
    options: LabTrainingOptions = {},
  ): AsyncGenerator<LabTrainingLine, void, undefined> {
    const now = options.now ?? Date.now;
    const deadline = now() + (options.timeBudgetMs ?? LAB_REPLAY_TIME_BUDGET_MS);
    const meta: LabTrainingMetaLine = {
      type: "meta",
      features: [...FEATURE_NAMES],
      since: range.since,
      until: range.until,
      warmupFrom: new Date(Date.parse(range.since) - LAB_REPLAY_WARMUP_MS).toISOString(),
      ruleScorer: "typescript_fallback_heuristic",
    };
    yield meta;

    const store = new IpProfileReplayStore();
    const totals = { rows: 0, batches: 0, events: 0 };
    let lastPruneMs = Number.NEGATIVE_INFINITY;
    let emittedAny = false;
    let pending: PendingBatchGroup | null = null;

    const replay = function* (group: PendingBatchGroup): Generator<LabTrainingRowLine> {
      const nowMs = Date.parse(group.key);
      if (nowMs - lastPruneMs >= IP_PROFILE_BUCKET_MS) {
        store.pruneExpired(nowMs);
        lastPruneMs = nowMs;
      }
      for (const [hostId, events] of group.byHost) {
        const profiles = store.recordBatch(organizationId, hostId ?? DELETED_HOST, events, nowMs);
        if (!group.inRange) {
          continue;
        }
        totals.batches += 1;
        totals.events += events.length;
        const eventsByIp = groupEventsByIp(events);
        for (const [ip, profile] of profiles) {
          const assessment = scoreProfileHeuristic(profile, eventsByIp.get(ip) ?? []);
          totals.rows += 1;
          yield {
            type: "row",
            ip,
            ts: group.key,
            hostId,
            ruleScore: assessment.riskScore,
            features: buildFeatureRow(profile),
          };
        }
      }
    };

    for await (const page of this.logs.iterateForReplay(organizationId, {
      since: range.since,
      until: range.until,
      warmupMs: LAB_REPLAY_WARMUP_MS,
      pageSize: options.pageSize ?? LAB_REPLAY_PAGE_SIZE,
    })) {
      for (const row of page) {
        if (pending && pending.key !== row.ingestedAtKey) {
          yield* replay(pending);
          emittedAny ||= pending.inRange;
          pending = null;
          // Only stop between two `ingested_at` values, after real progress, so a resume from
          // this key replays every batch exactly once.
          if (emittedAny && row.inRange && now() >= deadline) {
            yield this.end(totals, row.ingestedAtKey);
            return;
          }
        }
        pending ??= { key: row.ingestedAtKey, inRange: row.inRange, byHost: new Map() };
        const hostEvents = pending.byHost.get(row.hostId);
        if (hostEvents) {
          hostEvents.push(toEvent(row));
        } else {
          pending.byHost.set(row.hostId, [toEvent(row)]);
        }
      }
    }
    if (pending) {
      yield* replay(pending);
    }
    yield this.end(totals, null);
  }

  private end(
    totals: { rows: number; batches: number; events: number },
    resumeSince: string | null,
  ): LabTrainingEndLine {
    return { type: "end", complete: resumeSince === null, resumeSince, ...totals };
  }
}
