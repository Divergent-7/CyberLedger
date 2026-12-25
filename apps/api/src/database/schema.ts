import { sql } from "drizzle-orm";
import {
  boolean,
  char,
  check,
  cidr,
  index,
  inet,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  real,
  smallint,
  text,
  timestamp,
  unique,
  uuid,
  varchar,
} from "drizzle-orm/pg-core";

export type CustomFieldMappings = Partial<
  Record<
    | "src_ip"
    | "src_port"
    | "dst_ip"
    | "dst_port"
    | "username"
    | "http_method"
    | "endpoint"
    | "status_code"
    | "action"
    | "outcome"
    | "severity_initial"
    | "service_name",
    string[]
  >
>;

export interface NoiseFilterRules {
  ignorePaths?: string[];
  ignoreExtensions?: string[];
  dropLevels?: string[];
}

export type LogSourceLayer = "firewall" | "nginx" | "custom_app" | "linux_auth";

export interface TimelineDigestEntry {
  timestamp: string;
  layer: LogSourceLayer;
  serviceName: string | null;
  action: string | null;
  outcome: string | null;
  statusCode: number | null;
  dstPort: number | null;
  endpoint: string | null;
  summary: string;
}

export const hostStatusEnum = pgEnum("host_status", ["online", "offline"]);

export const logSourceLayerEnum = pgEnum("log_source_layer", [
  "firewall",
  "nginx",
  "custom_app",
  "linux_auth",
]);

export const incidentStatusEnum = pgEnum("incident_status", [
  "open",
  "mitigated",
  "resolved",
  "false_positive",
]);

export const incidentSeverityEnum = pgEnum("incident_severity", [
  "low",
  "medium",
  "high",
  "critical",
]);

export const incidentAnalysisSourceEnum = pgEnum("incident_analysis_source", [
  "heuristic_fallback",
  "ai_stage1",
  "ai_stage2_rag",
  "ai_stage2",
]);

export const incidentFlaggedByEnum = pgEnum("incident_flagged_by", ["rules", "model", "both"]);

export const mitigationActionEnum = pgEnum("mitigation_action", ["block", "unblock"]);

export const mitigationTriggerSourceEnum = pgEnum("mitigation_trigger_source", [
  "auto_soar",
  "manual_operator",
  "auto_expiry",
]);

export const mitigationDeliveryStatusEnum = pgEnum("mitigation_delivery_status", [
  "pending",
  "applied",
  "failed",
]);

/**
 * Column defaults of `organization_settings`, and what `SettingsService` returns for an org
 * that has no row yet, so the two cannot drift apart.
 */
export const DEFAULT_ORGANIZATION_SETTINGS = {
  autoBlockEnabled: true,
  autoBlockThreshold: 90,
  defaultBlockDurationMin: 60,
  noiseFilterEnabled: true,
} as const;

export const organizationSettings = pgTable("organization_settings", {
  organizationId: uuid("organization_id").primaryKey(),
  autoBlockEnabled: boolean("auto_block_enabled")
    .notNull()
    .default(DEFAULT_ORGANIZATION_SETTINGS.autoBlockEnabled),
  autoBlockThreshold: smallint("auto_block_threshold")
    .notNull()
    .default(DEFAULT_ORGANIZATION_SETTINGS.autoBlockThreshold),
  defaultBlockDurationMin: integer("default_block_duration_min")
    .notNull()
    .default(DEFAULT_ORGANIZATION_SETTINGS.defaultBlockDurationMin),
  customFieldMappings: jsonb("custom_field_mappings")
    .$type<CustomFieldMappings>()
    .notNull()
    .default(sql`'{}'::jsonb`),
  noiseFilterEnabled: boolean("noise_filter_enabled")
    .notNull()
    .default(DEFAULT_ORGANIZATION_SETTINGS.noiseFilterEnabled),
  noiseFilterRules: jsonb("noise_filter_rules")
    .$type<NoiseFilterRules>()
    .notNull()
    .default(sql`'{}'::jsonb`),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const apiKeys = pgTable(
  "api_keys",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    name: text("name").notNull(),
    keyPrefix: varchar("key_prefix", { length: 16 }).notNull(),
    keyHash: char("key_hash", { length: 64 }).notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdBy: uuid("created_by"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique("api_keys_key_hash_unique").on(table.keyHash),
    index("api_keys_org_idx").on(table.organizationId),
  ],
);

export const personalTokenScopeEnum = pgEnum("personal_token_scope", ["read", "write"]);

/**
 * User-owned management API credentials (CLI and scripts). Bound to one user and one organization;
 * only the SHA-256 hash of the token is stored.
 */
export const personalAccessTokens = pgTable(
  "personal_access_tokens",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    userId: uuid("user_id").notNull(),
    organizationId: uuid("organization_id").notNull(),
    name: text("name").notNull(),
    scope: personalTokenScopeEnum("scope").notNull(),
    tokenPrefix: varchar("token_prefix", { length: 16 }).notNull(),
    tokenHash: char("token_hash", { length: 64 }).notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique("personal_access_tokens_token_hash_unique").on(table.tokenHash),
    index("personal_access_tokens_user_org_idx").on(table.userId, table.organizationId),
  ],
);

export const hosts = pgTable(
  "hosts",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    hostKey: text("host_key").notNull(),
    hostname: text("hostname").notNull(),
    ipAddress: inet("ip_address"),
    osInfo: text("os_info"),
    agentVersion: text("agent_version"),
    status: hostStatusEnum("status").notNull().default("offline"),
    lastLogAt: timestamp("last_log_at", { withTimezone: true }),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique("hosts_org_host_key_unique").on(table.organizationId, table.hostKey),
    index("hosts_org_status_idx").on(table.organizationId, table.status),
    check("hosts_host_key_lowercase_check", sql`${table.hostKey} = lower(${table.hostKey})`),
  ],
);

export const allowlists = pgTable(
  "allowlists",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    cidr: cidr("cidr").notNull(),
    label: text("label").notNull(),
    createdBy: uuid("created_by"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [unique("allowlists_org_cidr_unique").on(table.organizationId, table.cidr)],
);

export const incidents = pgTable(
  "incidents",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    attackerIp: inet("attacker_ip").notNull(),
    status: incidentStatusEnum("status").notNull().default("open"),
    riskScore: smallint("risk_score").notNull(),
    severity: incidentSeverityEnum("severity").notNull(),
    layersTouched: text("layers_touched")
      .array()
      .notNull()
      .default(sql`ARRAY[]::text[]`),
    mitreTactics: text("mitre_tactics")
      .array()
      .notNull()
      .default(sql`ARRAY[]::text[]`),
    mitreTechniques: text("mitre_techniques")
      .array()
      .notNull()
      .default(sql`ARRAY[]::text[]`),
    title: text("title").notNull(),
    aiStoryline: text("ai_storyline"),
    remediationSteps: jsonb("remediation_steps")
      .$type<string[]>()
      .notNull()
      .default(sql`'[]'::jsonb`),
    analysisSource: incidentAnalysisSourceEnum("analysis_source"),
    /** The rules' part of `risk_score`. Null before #53, when the rules were the whole score. */
    ruleScore: smallint("rule_score"),
    /** The highest anomaly model score, 0 to 1. Null when no model scored the incident. */
    modelScore: real("model_score"),
    flaggedBy: incidentFlaggedByEnum("flagged_by"),
    timelineDigest: jsonb("timeline_digest")
      .$type<TimelineDigestEntry[]>()
      .notNull()
      .default(sql`'[]'::jsonb`),
    eventCount: integer("event_count").notNull().default(0),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull(),
    resolvedAt: timestamp("resolved_at", { withTimezone: true }),
    resolvedBy: uuid("resolved_by"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("incidents_org_status_risk_idx").on(
      table.organizationId,
      table.status,
      table.riskScore.desc(),
    ),
    index("incidents_org_attacker_status_idx").on(
      table.organizationId,
      table.attackerIp,
      table.status,
    ),
  ],
);

export const normalizedLogs = pgTable(
  "normalized_logs",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    hostId: uuid("host_id").references(() => hosts.id, { onDelete: "set null" }),
    incidentId: uuid("incident_id").references(() => incidents.id, { onDelete: "set null" }),
    timestamp: timestamp("timestamp", { withTimezone: true }).notNull(),
    ingestedAt: timestamp("ingested_at", { withTimezone: true }).notNull().defaultNow(),
    sourceLayer: logSourceLayerEnum("source_layer").notNull(),
    serviceName: text("service_name"),
    srcIp: inet("src_ip"),
    srcPort: integer("src_port"),
    dstIp: inet("dst_ip"),
    dstPort: integer("dst_port"),
    username: text("username"),
    httpMethod: text("http_method"),
    endpoint: text("endpoint"),
    statusCode: smallint("status_code"),
    action: text("action"),
    outcome: text("outcome"),
    severityInitial: text("severity_initial"),
    rawMessage: text("raw_message"),
    rawData: jsonb("raw_data").$type<Record<string, unknown>>(),
  },
  (table) => [
    index("normalized_logs_org_ts_idx").on(table.organizationId, table.timestamp.desc()),
    index("normalized_logs_org_src_ip_ts_idx").on(
      table.organizationId,
      table.srcIp,
      table.timestamp.desc(),
    ),
    // Training-table replay (`GET /api/v1/lab/training-rows`) reads in ingest order.
    index("normalized_logs_org_ingested_idx").on(table.organizationId, table.ingestedAt, table.id),
    index("normalized_logs_incident_idx")
      .on(table.incidentId)
      .where(sql`${table.incidentId} IS NOT NULL`),
  ],
);

export const mitigations = pgTable(
  "mitigations",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    organizationId: uuid("organization_id").notNull(),
    incidentId: uuid("incident_id").references(() => incidents.id, { onDelete: "set null" }),
    targetIp: inet("target_ip").notNull(),
    action: mitigationActionEnum("action").notNull(),
    triggerSource: mitigationTriggerSourceEnum("trigger_source").notNull(),
    durationMinutes: integer("duration_minutes"),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    triggeredBy: uuid("triggered_by"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("mitigations_org_target_created_idx").on(
      table.organizationId,
      table.targetIp,
      table.createdAt.desc(),
    ),
    index("mitigations_org_expires_idx").on(table.organizationId, table.expiresAt),
  ],
);

export const mitigationDeliveries = pgTable(
  "mitigation_deliveries",
  {
    id: uuid("id")
      .primaryKey()
      .default(sql`uuidv7()`),
    mitigationId: uuid("mitigation_id")
      .notNull()
      .references(() => mitigations.id, { onDelete: "cascade" }),
    hostId: uuid("host_id")
      .notNull()
      .references(() => hosts.id, { onDelete: "cascade" }),
    status: mitigationDeliveryStatusEnum("status").notNull().default("pending"),
    errorMessage: text("error_message"),
    appliedAt: timestamp("applied_at", { withTimezone: true }),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique("mitigation_deliveries_mitigation_host_unique").on(table.mitigationId, table.hostId),
    index("mitigation_deliveries_host_status_idx").on(table.hostId, table.status),
  ],
);

export type OrganizationSettingsRow = typeof organizationSettings.$inferSelect;
export type NewOrganizationSettingsRow = typeof organizationSettings.$inferInsert;
export type ApiKeyRow = typeof apiKeys.$inferSelect;
export type NewApiKeyRow = typeof apiKeys.$inferInsert;
export type PersonalAccessTokenRow = typeof personalAccessTokens.$inferSelect;
export type NewPersonalAccessTokenRow = typeof personalAccessTokens.$inferInsert;
export type HostRow = typeof hosts.$inferSelect;
export type NewHostRow = typeof hosts.$inferInsert;
export type AllowlistRow = typeof allowlists.$inferSelect;
export type NewAllowlistRow = typeof allowlists.$inferInsert;
export type IncidentRow = typeof incidents.$inferSelect;
export type NewIncidentRow = typeof incidents.$inferInsert;
export type IncidentStatus = IncidentRow["status"];
export type IncidentSeverity = IncidentRow["severity"];
export type IncidentFlaggedBy = NonNullable<IncidentRow["flaggedBy"]>;
export type IncidentAnalysisSource = NonNullable<IncidentRow["analysisSource"]>;
export type NormalizedLogRow = typeof normalizedLogs.$inferSelect;
export type NewNormalizedLogRow = typeof normalizedLogs.$inferInsert;
export type MitigationRow = typeof mitigations.$inferSelect;
export type NewMitigationRow = typeof mitigations.$inferInsert;
export type MitigationDeliveryRow = typeof mitigationDeliveries.$inferSelect;
export type NewMitigationDeliveryRow = typeof mitigationDeliveries.$inferInsert;
