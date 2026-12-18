import type {
  ApiHost,
  ApiIncident,
  ApiLogsResponse,
  ApiMitigationDelivery,
  ApiMitigationWithDeliveries,
  ApiNormalizedLog,
  AttackVector,
  FeedRow,
  FeedTone,
  IncidentAnalysisSource,
  LogsQueryFilter,
  TabId,
  TimeRange,
  TrafficPoint,
} from "@/lib/types";

export const TITLES: Record<TabId, string> = {
  overview: "Security overview",
  incidents: "Active incidents",
  feed: "Forensic event stream",
  blocked: "Blocked IPs and mitigations",
  servers: "Connected host agents",
  "api-keys": "API keys",
  allowlists: "CIDR allowlists",
  settings: "Organization settings",
};

const MITRE_LABELS: Readonly<Record<string, { name: string; color: string }>> = {
  T1110: { name: "Brute Force", color: "#D9A14A" },
  "T1110.001": { name: "Password Guessing", color: "#D9A14A" },
  "T1110.004": { name: "Credential Stuffing", color: "#9C9A93" },
  T1595: { name: "Active Scanning", color: "#7B95B5" },
  T1046: { name: "Network Service Discovery", color: "#7B95B5" },
  T1190: { name: "Exploit Public-Facing App", color: "#E06C62" },
  T1083: { name: "File & Directory Discovery", color: "#7FA982" },
  T1078: { name: "Valid Accounts", color: "#C586C0" },
  T1021: { name: "Remote Services", color: "#D9A14A" },
  T1548: { name: "Abuse Elevation Control", color: "#E06C62" },
  T1498: { name: "Network Denial of Service", color: "#E06C62" },
};

const ANALYSIS_SOURCE_BADGES: Readonly<
  Record<IncidentAnalysisSource, { label: string; description: string }>
> = {
  heuristic_fallback: {
    label: "Rule-based",
    description: "Scored by the API's fallback heuristics; the AI service was unavailable.",
  },
  ai_stage1: {
    label: "AI stage 1",
    description: "Scored by the AI service's fast stage-1 triage; no MITRE RAG synthesis.",
  },
  ai_stage2_rag: {
    label: "MITRE RAG",
    description:
      "Stage-2 MITRE RAG template narrative; no LLM was configured or the LLM call failed.",
  },
  ai_stage2: {
    label: "LLM",
    description: "Stage-2 narrative written by the LLM from MITRE RAG context.",
  },
};

export function analysisSourceBadge(source: IncidentAnalysisSource | null): {
  label: string;
  description: string;
} {
  return source
    ? ANALYSIS_SOURCE_BADGES[source]
    : { label: "Unknown source", description: "Recorded before the scorer was tracked." };
}

const FALLBACK_COLORS = ["#D9A14A", "#7B95B5", "#E06C62", "#7FA982", "#9C9A93"];
const ADMIN_ROLES = new Set<string>(["owner", "admin"]);

export function canManageOrg(role: string | null | undefined): boolean {
  return typeof role === "string" && ADMIN_ROLES.has(role);
}

export function canMitigate(role: string | null | undefined): boolean {
  return typeof role === "string" && role !== "viewer";
}

const pad = (n: number) => String(n).padStart(2, "0");

export function fmtTime(value: Date | string | null | undefined): string {
  if (!value) return "--:--:--";
  const d = typeof value === "string" ? new Date(value) : value;
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function fmtCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

export function fmtRelativeTime(value: string | null | undefined, nowMs = Date.now()): string {
  if (!value) return "never";
  const ts = Date.parse(value);
  if (Number.isNaN(ts)) return "unknown";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 15) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}

export function getTimeRangeMs(range: TimeRange): number {
  switch (range) {
    case "1h":
      return 60 * 60 * 1000;
    case "24h":
      return 24 * 60 * 60 * 1000;
    case "7d":
      return 7 * 24 * 60 * 60 * 1000;
  }
}

export function getTimeRangeStartIso(range: TimeRange, now = new Date()): string {
  return new Date(now.getTime() - getTimeRangeMs(range)).toISOString();
}

const LOGS_PAGE_SIZE = 200;
const SEARCHED_LOG_FIELDS = [
  "rawMessage",
  "endpoint",
  "serviceName",
  "username",
  "action",
] as const;

/** Mirrors the API's `GET /api/v1/logs` filter, including its ILIKE search over the same columns. */
export function logMatchesFilter(
  log: ApiNormalizedLog,
  filter: LogsQueryFilter,
  nowMs: number,
): boolean {
  if (filter.hostId !== "all" && log.hostId !== filter.hostId) return false;
  if (filter.layerFilter !== "all" && log.sourceLayer !== filter.layerFilter) return false;
  if (Date.parse(log.timestamp) < nowMs - getTimeRangeMs(filter.range)) return false;
  const search = filter.query.trim().toLowerCase();
  if (!search) return true;
  return SEARCHED_LOG_FIELDS.some((field) => log[field]?.toLowerCase().includes(search) ?? false);
}

/** Merges live `logs:ingested` rows into a cached logs page, keeping only rows the page's filter would return. */
export function mergeIngestedLogs(
  page: ApiLogsResponse,
  incoming: readonly ApiNormalizedLog[],
  filter: LogsQueryFilter,
  nowMs = Date.now(),
): ApiLogsResponse {
  const existingIds = new Set(page.logs.map((row) => row.id));
  const fresh = incoming.filter(
    (row) => !existingIds.has(row.id) && logMatchesFilter(row, filter, nowMs),
  );
  if (fresh.length === 0) return page;
  const logs = [...fresh, ...page.logs]
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
    .slice(0, LOGS_PAGE_SIZE);
  return { ...page, logs, total: page.total + fresh.length };
}

export function isThreatLog(log: ApiNormalizedLog): boolean {
  if (log.incidentId) return true;
  if (log.outcome === "failure" || log.outcome === "denied") return true;
  if (log.statusCode !== null && log.statusCode >= 400) return true;
  if (log.severityInitial === "high" || log.severityInitial === "critical") return true;
  return false;
}

export function buildTrafficSeries(
  logs: readonly ApiNormalizedLog[],
  range: TimeRange,
  now = new Date(),
): TrafficPoint[] {
  const bucketCount = range === "7d" ? 7 : 12;
  const totalMs = getTimeRangeMs(range);
  const bucketMs = totalMs / bucketCount;
  const endMs = now.getTime();
  const startMs = endMs - totalMs;
  const dayNames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

  const buckets: TrafficPoint[] = Array.from({ length: bucketCount }, (_, idx) => {
    const bucketDate = new Date(startMs + (idx + 1) * bucketMs);
    const label =
      range === "7d"
        ? (dayNames[bucketDate.getDay()] ?? "Day")
        : `${pad(bucketDate.getHours())}:${pad(bucketDate.getMinutes())}`;
    return { t: label, events: 0, threats: 0 };
  });

  for (const log of logs) {
    const ts = Date.parse(log.timestamp);
    if (Number.isNaN(ts) || ts < startMs || ts > endMs + bucketMs) {
      continue;
    }
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((ts - startMs) / bucketMs)));
    const bucket = buckets[idx];
    if (!bucket) continue;
    bucket.events += 1;
    if (isThreatLog(log)) {
      bucket.threats += 1;
    }
  }

  return buckets;
}

export function buildAttackVectors(incidents: readonly ApiIncident[]): {
  vectors: AttackVector[];
  maxCount: number;
  totalHits: number;
} {
  const counts = new Map<string, number>();

  for (const incident of incidents) {
    const weight = Math.max(1, incident.eventCount);
    if (incident.mitreTechniques.length === 0) {
      counts.set("UNMAPPED", (counts.get("UNMAPPED") ?? 0) + weight);
      continue;
    }
    for (const technique of incident.mitreTechniques) {
      counts.set(technique, (counts.get(technique) ?? 0) + weight);
    }
  }

  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  let maxCount = 1;
  let totalHits = 0;

  const vectors: AttackVector[] = sorted.map(([code, count], idx) => {
    if (count > maxCount) maxCount = count;
    totalHits += count;
    const known = MITRE_LABELS[code];
    return {
      mitre: code,
      name: known?.name ?? (code === "UNMAPPED" ? "Correlated Anomaly" : `MITRE ${code}`),
      count,
      color: known?.color ?? FALLBACK_COLORS[idx % FALLBACK_COLORS.length] ?? "#7B95B5",
    };
  });

  return { vectors, maxCount, totalHits };
}

export function logToFeedRow(
  log: ApiNormalizedLog,
  hostMap: ReadonlyMap<string, ApiHost>,
  isNew = false,
): FeedRow {
  let cls: FeedTone = "ok";
  if (log.severityInitial === "critical" || (log.statusCode !== null && log.statusCode >= 500)) {
    cls = "bad";
  } else if (log.outcome === "denied") {
    cls = "block";
  } else if (
    log.outcome === "failure" ||
    log.severityInitial === "high" ||
    log.severityInitial === "medium" ||
    (log.statusCode !== null && log.statusCode >= 400)
  ) {
    cls = "warn";
  }

  const summaryParts: string[] = [];
  if (log.httpMethod && log.endpoint) {
    summaryParts.push(`${log.httpMethod} ${log.endpoint}`);
    if (log.statusCode !== null) summaryParts.push(String(log.statusCode));
  } else if (log.rawMessage) {
    summaryParts.push(log.rawMessage);
  } else {
    if (log.serviceName) summaryParts.push(log.serviceName);
    if (log.action) summaryParts.push(log.action);
    if (log.username) summaryParts.push(`user=${log.username}`);
    if (log.dstPort !== null) summaryParts.push(`:${log.dstPort}`);
  }

  const tag =
    log.outcome && log.outcome !== "unknown"
      ? `${log.sourceLayer}:${log.outcome}`
      : log.sourceLayer;

  const hostName = log.hostId ? hostMap.get(log.hostId)?.hostname : undefined;

  return {
    id: log.id,
    ts: fmtTime(log.timestamp),
    cls,
    ip: log.srcIp ?? hostName ?? "internal",
    msg: summaryParts.join(" ").trim() || `${log.sourceLayer} event`,
    tag,
    layer: log.sourceLayer,
    hostName,
    isNew,
  };
}

export function upsertIncidentList(
  list: readonly ApiIncident[],
  incoming: ApiIncident,
): ApiIncident[] {
  const next = list.filter((item) => item.id !== incoming.id);
  next.push(incoming);
  next.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    return Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt);
  });
  return next;
}

/** Mirrors the API's `markMitigatedIfOpen`: blocking an IP only moves an `open` incident to `mitigated`. */
export function markIncidentMitigated(
  list: readonly ApiIncident[],
  incidentId: string,
): ApiIncident[] {
  return list.map((inc) =>
    inc.id === incidentId && inc.status === "open" ? { ...inc, status: "mitigated" } : inc,
  );
}

export function upsertMitigationList(
  list: readonly ApiMitigationWithDeliveries[],
  incoming: ApiMitigationWithDeliveries,
): ApiMitigationWithDeliveries[] {
  const next = list.filter((item) => item.mitigation.id !== incoming.mitigation.id);
  next.unshift(incoming);
  next.sort((a, b) => Date.parse(b.mitigation.createdAt) - Date.parse(a.mitigation.createdAt));
  return next;
}

export function applyDeliveryUpdate(
  list: readonly ApiMitigationWithDeliveries[],
  delivery: ApiMitigationDelivery,
): ApiMitigationWithDeliveries[] {
  return list.map((entry) => {
    if (entry.mitigation.id !== delivery.mitigationId) {
      return entry;
    }
    const exists = entry.deliveries.some((item) => item.id === delivery.id);
    const deliveries = exists
      ? entry.deliveries.map((item) => (item.id === delivery.id ? delivery : item))
      : [...entry.deliveries, delivery];
    return { ...entry, deliveries };
  });
}

export function getLatestMitigationForIp(
  targetIp: string,
  mitigations: readonly ApiMitigationWithDeliveries[],
): ApiMitigationWithDeliveries | undefined {
  return mitigations.find((item) => item.mitigation.targetIp === targetIp);
}

export function isIpCurrentlyBlocked(
  targetIp: string,
  mitigations: readonly ApiMitigationWithDeliveries[],
  nowMs = Date.now(),
): boolean {
  const latest = getLatestMitigationForIp(targetIp, mitigations);
  if (!latest || latest.mitigation.action !== "block") {
    return false;
  }
  if (!latest.mitigation.expiresAt) {
    return true;
  }
  const expiresMs = Date.parse(latest.mitigation.expiresAt);
  return Number.isNaN(expiresMs) || expiresMs > nowMs;
}

export function summarizeDeliveries(deliveries: readonly ApiMitigationDelivery[]): {
  applied: number;
  pending: number;
  failed: number;
  total: number;
} {
  let applied = 0;
  let pending = 0;
  let failed = 0;
  for (const delivery of deliveries) {
    if (delivery.status === "applied") applied += 1;
    else if (delivery.status === "failed") failed += 1;
    else pending += 1;
  }
  return { applied, pending, failed, total: deliveries.length };
}
