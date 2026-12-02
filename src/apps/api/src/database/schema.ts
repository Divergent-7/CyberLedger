import { sql } from "drizzle-orm";
import {
  boolean,
  char,
  index,
  inet,
  integer,
  jsonb,
  pgEnum,
  pgTable,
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

export const hostStatusEnum = pgEnum("host_status", ["online", "offline"]);

export const logSourceLayerEnum = pgEnum("log_source_layer", [
  "firewall",
  "nginx",
  "custom_app",
  "linux_auth",
]);

export const organizationSettings = pgTable("organization_settings", {
  organizationId: uuid("organization_id").primaryKey(),
  autoBlockEnabled: boolean("auto_block_enabled").notNull().default(true),
  autoBlockThreshold: smallint("auto_block_threshold").notNull().default(90),
  defaultBlockDurationMin: integer("default_block_duration_min").notNull().default(60),
  customFieldMappings: jsonb("custom_field_mappings")
    .$type<CustomFieldMappings>()
    .notNull()
    .default(sql`'{}'::jsonb`),
  noiseFilterEnabled: boolean("noise_filter_enabled").notNull().default(true),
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
    incidentId: uuid("incident_id"),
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
    index("normalized_logs_incident_idx")
      .on(table.incidentId)
      .where(sql`${table.incidentId} IS NOT NULL`),
  ],
);

export type OrganizationSettingsRow = typeof organizationSettings.$inferSelect;
export type NewOrganizationSettingsRow = typeof organizationSettings.$inferInsert;
export type ApiKeyRow = typeof apiKeys.$inferSelect;
export type NewApiKeyRow = typeof apiKeys.$inferInsert;
export type HostRow = typeof hosts.$inferSelect;
export type NewHostRow = typeof hosts.$inferInsert;
export type NormalizedLogRow = typeof normalizedLogs.$inferSelect;
export type NewNormalizedLogRow = typeof normalizedLogs.$inferInsert;
