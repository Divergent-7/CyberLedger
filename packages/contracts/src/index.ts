import ipaddr from "ipaddr.js";
import { z } from "zod";

// ---------------------------------------------------------------------------
// Shared validation schemas & CIDR/IP helpers
// ---------------------------------------------------------------------------

export const UuidSchema = z.uuid("Expected a valid UUID");

export const ApiKeyNameSchema = z
  .string()
  .trim()
  .min(1, "API key name is required")
  .max(120, "API key name must be at most 120 characters");

/**
 * ipaddr.js `isValid` also accepts octal, hex, short and integer IPv4 ("010.0.0.1" parses as
 * 8.0.0.1), which Postgres `inet` reads as decimal or rejects. Accept dotted-quad decimal IPv4
 * only, alone or as the tail of an IPv6 address. `node:net` is not available in the dashboard bundle.
 */
function isStrictIp(value: string): boolean {
  if (ipaddr.IPv4.isValidFourPartDecimal(value)) {
    return true;
  }
  if (!ipaddr.IPv6.isValid(value)) {
    return false;
  }
  const tail = value.slice(value.lastIndexOf(":") + 1);
  return !tail.includes(".") || ipaddr.IPv4.isValidFourPartDecimal(tail);
}

export function isValidIp(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("/")) {
    return false;
  }
  return isStrictIp(trimmed);
}

/**
 * Normalize an IPv4/IPv6 address or CIDR range into canonical PostgreSQL `cidr` notation.
 * Bare IPs become /32 (IPv4) or /128 (IPv6); CIDR ranges have host bits zeroed and IPv6 compressed.
 */
export function normalizeCidrInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  const slashIndex = trimmed.indexOf("/");
  if (slashIndex === -1) {
    if (!isStrictIp(trimmed)) {
      return null;
    }
    try {
      const addr = ipaddr.parse(trimmed);
      const maxPrefix = addr.kind() === "ipv4" ? 32 : 128;
      return `${addr.toString()}/${maxPrefix}`;
    } catch {
      return null;
    }
  }

  if (trimmed.indexOf("/", slashIndex + 1) !== -1) {
    return null;
  }

  const addressPart = trimmed.slice(0, slashIndex);
  const prefixRaw = trimmed.slice(slashIndex + 1);
  if (!/^\d{1,3}$/.test(prefixRaw) || !isStrictIp(addressPart)) {
    return null;
  }

  try {
    const [addr, prefix] = ipaddr.parseCIDR(trimmed);
    const network =
      addr.kind() === "ipv4"
        ? ipaddr.IPv4.networkAddressFromCIDR(trimmed)
        : ipaddr.IPv6.networkAddressFromCIDR(trimmed);
    return `${network.toString()}/${prefix}`;
  } catch {
    return null;
  }
}

export const IpSchema = z
  .string()
  .trim()
  .refine((value) => isValidIp(value), "Expected a valid IPv4 or IPv6 address");

export const LogSourceLayerSchema = z.enum(["firewall", "nginx", "custom_app", "linux_auth"]);
export type LogSourceLayer = z.infer<typeof LogSourceLayerSchema>;

export const LogOutcomeSchema = z.enum(["success", "failure", "allowed", "denied", "unknown"]);
export type LogOutcome = z.infer<typeof LogOutcomeSchema>;

export const IncidentStatusSchema = z.enum(["open", "mitigated", "resolved", "false_positive"]);
export type IncidentStatus = z.infer<typeof IncidentStatusSchema>;

export const IncidentSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type IncidentSeverity = z.infer<typeof IncidentSeveritySchema>;

/**
 * Who wrote an incident's current title/storyline/remediation. The risk score always comes from
 * the API's TypeScript rules, whatever the source. `heuristic_fallback` means the rules wrote the
 * text too, because the AI service was off or failed; `ai_stage1` is the AI service's short summary.
 * `ai_stage2` means an LLM wrote the narrative; `ai_stage2_rag` means stage 2 ran but
 * fell back to the MITRE RAG template (LLM not configured or the call failed).
 */
export const IncidentAnalysisSourceSchema = z.enum([
  "heuristic_fallback",
  "ai_stage1",
  "ai_stage2_rag",
  "ai_stage2",
]);
export type IncidentAnalysisSource = z.infer<typeof IncidentAnalysisSourceSchema>;

/** What opened the incident. `model` means the rules alone would not have. */
export const IncidentFlaggedBySchema = z.enum(["rules", "model", "both"]);
export type IncidentFlaggedBy = z.infer<typeof IncidentFlaggedBySchema>;

export const HostStatusSchema = z.enum(["online", "offline"]);
export type HostStatus = z.infer<typeof HostStatusSchema>;

export const MitigationActionSchema = z.enum(["block", "unblock"]);
export type MitigationAction = z.infer<typeof MitigationActionSchema>;

export const MitigationTriggerSourceSchema = z.enum([
  "auto_soar",
  "manual_operator",
  "auto_expiry",
]);
export type MitigationTriggerSource = z.infer<typeof MitigationTriggerSourceSchema>;

export const MitigationDeliveryStatusSchema = z.enum(["pending", "applied", "failed"]);
export type MitigationDeliveryStatus = z.infer<typeof MitigationDeliveryStatusSchema>;

export const FieldCandidateListSchema = z
  .array(z.string().trim().min(1).max(64))
  .max(20, "At most 20 field aliases per normalized column");

export const CustomFieldMappingsSchema = z
  .object({
    src_ip: FieldCandidateListSchema.optional(),
    src_port: FieldCandidateListSchema.optional(),
    dst_ip: FieldCandidateListSchema.optional(),
    dst_port: FieldCandidateListSchema.optional(),
    username: FieldCandidateListSchema.optional(),
    http_method: FieldCandidateListSchema.optional(),
    endpoint: FieldCandidateListSchema.optional(),
    status_code: FieldCandidateListSchema.optional(),
    action: FieldCandidateListSchema.optional(),
    outcome: FieldCandidateListSchema.optional(),
    severity_initial: FieldCandidateListSchema.optional(),
    service_name: FieldCandidateListSchema.optional(),
  })
  .strict();

export type CustomFieldMappings = z.infer<typeof CustomFieldMappingsSchema>;

export const NoiseFilterRulesSchema = z
  .object({
    ignorePaths: z.array(z.string().trim().min(1).max(200)).max(100).optional(),
    ignoreExtensions: z.array(z.string().trim().min(1).max(32)).max(100).optional(),
    dropLevels: z.array(z.string().trim().min(1).max(32)).max(20).optional(),
  })
  .strict();

export type NoiseFilterRules = z.infer<typeof NoiseFilterRulesSchema>;

export const UpdateSettingsBodySchema = z
  .object({
    auto_block_enabled: z.boolean().optional(),
    auto_block_threshold: z.number().int().min(1).max(100).optional(),
    default_block_duration_min: z.number().int().min(1).max(43_200).optional(),
    noise_filter_enabled: z.boolean().optional(),
    noise_filter_rules: NoiseFilterRulesSchema.optional(),
    custom_field_mappings: CustomFieldMappingsSchema.optional(),
  })
  .strict()
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    message: "At least one setting field must be provided",
  });

export type UpdateSettingsBody = z.infer<typeof UpdateSettingsBodySchema>;

export const CreateAllowlistSchema = z.object({
  cidr: z
    .string()
    .trim()
    .transform((value) => normalizeCidrInput(value))
    .refine((value): value is string => value !== null, "Expected a valid IPv4/IPv6 IP or CIDR"),
  label: z
    .string()
    .trim()
    .min(1, "Label is required")
    .max(120, "Label must be at most 120 characters"),
});

export const CreateApiKeySchema = z.object({
  name: ApiKeyNameSchema,
});

export const BlockIpBodySchema = z.object({
  target_ip: IpSchema,
  incident_id: UuidSchema.nullable().optional(),
  duration_minutes: z.number().int().min(1).max(43_200).nullable().optional(),
});

export const UnblockIpBodySchema = z.object({
  target_ip: IpSchema,
  incident_id: UuidSchema.nullable().optional(),
});

export const UpdateIncidentStatusSchema = z.object({
  status: IncidentStatusSchema,
});

export const CreateOrganizationSchema = z.object({
  name: z
    .string()
    .trim()
    .min(2, "Organization name must be between 2 and 80 characters")
    .max(80, "Organization name must be between 2 and 80 characters"),
});

export const LoginFormSchema = z.object({
  email: z.string().trim().email("Enter a valid email address."),
  password: z.string().min(1, "Enter your password to sign in."),
  remember: z.boolean(),
});

export const SignupFormSchema = z.object({
  fullName: z.string().trim().min(1, "Enter your full name."),
  email: z.string().trim().email("Enter a valid work email."),
  password: z.string().min(8, "Password must be at least 8 characters."),
});

// ---------------------------------------------------------------------------
// Shared auth & user helpers
// ---------------------------------------------------------------------------

export interface AuthUser {
  id: string;
  email: string;
  name: string | null;
  emailVerified: boolean;
  createdAt: string | null;
}

export interface UserOrganization {
  id: string;
  name: string;
  slug: string;
  role: string;
}

export interface SessionResponse {
  user?: AuthUser;
  token?: string | null;
  organizations?: UserOrganization[];
  activeOrganizationId?: string | null;
}

const WHITESPACE_RE = /\s+/;

export function getUserInitials(name?: string | null, email?: string): string {
  const source = (name?.trim() || email?.split("@")[0] || "CL").trim();
  const parts = source.split(WHITESPACE_RE).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export function getUserDisplayName(user: Pick<AuthUser, "name" | "email">): string {
  const trimmed = user.name?.trim();
  if (trimmed) return trimmed;
  return user.email.split("@")[0] || user.email;
}

// ---------------------------------------------------------------------------
// Shared API wire DTOs
// ---------------------------------------------------------------------------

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

export interface ApiIncident {
  id: string;
  organizationId: string;
  attackerIp: string;
  status: IncidentStatus;
  riskScore: number;
  severity: IncidentSeverity;
  layersTouched: string[];
  mitreTactics: string[];
  mitreTechniques: string[];
  title: string;
  aiStoryline: string | null;
  remediationSteps: string[];
  /** Null for incidents created before the source was recorded. */
  analysisSource: IncidentAnalysisSource | null;
  /** The rules' part of `riskScore`, and the only score auto-block uses. */
  ruleScore: number | null;
  /** The anomaly model's highest score, 0 to 1. Null when no model scored the incident. */
  modelScore: number | null;
  /** Null for incidents created before the model was connected. */
  flaggedBy: IncidentFlaggedBy | null;
  timelineDigest: TimelineDigestEntry[];
  eventCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt: string | null;
  resolvedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ApiIpProfile {
  organizationId: string;
  ip: string;
  firstSeenAt: string;
  lastSeenAt: string;
  totalEvents: number;
  counters: {
    firewallBlocks: number;
    /** Events with an HTTP status code. Absent on profiles stored before it existed. */
    httpResponses?: number;
    http4xx: number;
    http5xx: number;
    authFailures: number;
    authSuccesses: number;
    appErrors: number;
  };
  layersTouched: LogSourceLayer[];
  targetedPorts: number[];
  targetedPaths: string[];
  targetedUsernames: string[];
  targetedHosts: string[];
  timeline: TimelineDigestEntry[];
}

export interface ApiNormalizedLog {
  id: string;
  organizationId: string;
  hostId: string | null;
  incidentId: string | null;
  timestamp: string;
  ingestedAt: string;
  sourceLayer: LogSourceLayer;
  serviceName: string | null;
  srcIp: string | null;
  srcPort: number | null;
  dstIp: string | null;
  dstPort: number | null;
  username: string | null;
  httpMethod: string | null;
  endpoint: string | null;
  statusCode: number | null;
  action: string | null;
  outcome: string | null;
  severityInitial: string | null;
  rawMessage: string | null;
  rawData: Record<string, unknown> | null;
}

export interface ApiIncidentDetail {
  incident: ApiIncident;
  recentLogs: ApiNormalizedLog[];
  ipProfile: ApiIpProfile | null;
}

export interface ApiLogsResponse {
  logs: ApiNormalizedLog[];
  total: number;
  limit: number;
  offset: number;
  /** Pass as `cursor` to fetch the next page; `null` on the last page. */
  nextCursor?: string | null;
}

export interface ApiHost {
  id: string;
  organizationId: string;
  hostKey: string;
  hostname: string;
  ipAddress: string | null;
  osInfo: string | null;
  agentVersion: string | null;
  status: HostStatus;
  lastLogAt: string | null;
  lastSeenAt: string | null;
  createdAt: string;
}

export interface ApiMitigation {
  id: string;
  organizationId: string;
  incidentId: string | null;
  targetIp: string;
  action: MitigationAction;
  triggerSource: MitigationTriggerSource;
  durationMinutes: number | null;
  expiresAt: string | null;
  triggeredBy: string | null;
  createdAt: string;
}

export interface ApiMitigationDelivery {
  id: string;
  mitigationId: string;
  hostId: string;
  status: MitigationDeliveryStatus;
  errorMessage: string | null;
  appliedAt: string | null;
  updatedAt: string;
}

export interface ApiMitigationWithDeliveries {
  mitigation: ApiMitigation;
  deliveries: ApiMitigationDelivery[];
}

export interface ApiAllowlist {
  id: string;
  organizationId: string;
  cidr: string;
  label: string;
  createdBy: string | null;
  createdAt: string;
}

export interface ApiKeyMetadata {
  id: string;
  organizationId: string;
  name: string;
  keyPrefix: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdBy: string | null;
  createdAt: string;
}

export interface ApiCreatedKey extends ApiKeyMetadata {
  apiKey: string;
}

export type DevicePairingStatus = "pending" | "approved" | "denied";

export interface ApiDevicePairingLookup {
  status: DevicePairingStatus;
  client: DeviceAuthClient;
  userCode: string;
  hostname: string;
  osInfo: string | null;
  expiresAt: string;
}

export type ApiDevicePairingDecision =
  | {
      status: "approved";
      client: "agent";
      userCode: string;
      hostname: string;
      apiKeyId: string;
      organizationId: string;
    }
  | {
      status: "approved";
      client: "cli";
      userCode: string;
      hostname: string;
      personalTokenId: string;
      organizationId: string;
    }
  | {
      status: "denied";
      userCode: string;
      hostname: string;
    };

export interface ApiOrganizationSettings {
  organizationId: string;
  autoBlockEnabled: boolean;
  autoBlockThreshold: number;
  defaultBlockDurationMin: number;
  customFieldMappings: CustomFieldMappings;
  noiseFilterEnabled: boolean;
  noiseFilterRules: NoiseFilterRules;
  createdAt: string | null;
  updatedAt: string | null;
}

// ---------------------------------------------------------------------------
// List query schemas (shared by the API controllers and the management CLI)
// ---------------------------------------------------------------------------

export const ListIncidentsQuerySchema = z.object({
  status: IncidentStatusSchema.optional(),
  severity: IncidentSeveritySchema.optional(),
  attacker_ip: IpSchema.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

const IsoDateSchema = z
  .string()
  .trim()
  .refine((value) => !Number.isNaN(Date.parse(value)), "Expected a valid ISO-8601 timestamp")
  .transform((value) => new Date(value));

/** Largest `limit` accepted by `GET /api/v1/logs`. */
export const LOGS_MAX_PAGE_SIZE = 1000;

/**
 * Keyset position in the logs listing, ordered by `(timestamp DESC, id DESC)`. `timestamp` keeps
 * Postgres' full microsecond precision so rows sharing a millisecond are never skipped.
 */
export interface LogsCursor {
  timestamp: string;
  id: string;
}

const LOGS_CURSOR_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/;

/** Encodes a keyset position as the opaque `cursor` / `nextCursor` string of the logs API. */
export function encodeLogsCursor(cursor: LogsCursor): string {
  return `${cursor.timestamp}_${cursor.id}`;
}

export const LogsCursorSchema = z
  .string()
  .trim()
  .max(100)
  .transform((value, ctx): LogsCursor => {
    const [timestamp = "", id = "", ...rest] = value.split("_");
    if (
      rest.length > 0 ||
      !LOGS_CURSOR_TIMESTAMP.test(timestamp) ||
      !UuidSchema.safeParse(id).success
    ) {
      ctx.addIssue({
        code: "custom",
        message: "Expected a cursor returned as 'nextCursor' by this endpoint",
      });
      return z.NEVER;
    }
    return { timestamp, id };
  });

export const ListLogsQuerySchema = z
  .object({
    source_layer: LogSourceLayerSchema.optional(),
    src_ip: IpSchema.optional(),
    host_id: UuidSchema.optional(),
    incident_id: UuidSchema.optional(),
    outcome: LogOutcomeSchema.optional(),
    search: z.string().trim().min(1).max(200).optional(),
    from: IsoDateSchema.optional(),
    to: IsoDateSchema.optional(),
    limit: z.coerce.number().int().min(1).max(LOGS_MAX_PAGE_SIZE).default(50),
    offset: z.coerce.number().int().min(0).default(0),
    /** Continue after the last row of a previous page (its `nextCursor`); replaces `offset`. */
    cursor: LogsCursorSchema.optional(),
  })
  .refine((query) => !query.from || !query.to || query.from.getTime() <= query.to.getTime(), {
    message: "'from' must be earlier than or equal to 'to'",
    path: ["from"],
  })
  .refine((query) => !query.cursor || query.offset === 0, {
    message: "Use either 'cursor' or 'offset', not both",
    path: ["offset"],
  });

/** Longest `since` → `until` range `GET /api/v1/lab/training-rows` accepts. */
export const LAB_TRAINING_MAX_RANGE_DAYS = 14;

/**
 * Strict ISO-8601 with an explicit offset, up to microseconds. Kept as a string so a
 * `resumeSince` returned by the stream round-trips at Postgres' full precision.
 */
const LAB_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/;
const LabTimestampSchema = z
  .string()
  .trim()
  .refine(
    (value) => LAB_TIMESTAMP.test(value) && !Number.isNaN(Date.parse(value)),
    "Expected an ISO-8601 timestamp with a time zone, e.g. 2026-12-19T08:00:00Z",
  );

export const LabTrainingRowsQuerySchema = z
  .object({
    /** Inclusive start, on `ingested_at`: snapshots of batches ingested at or after it. */
    since: LabTimestampSchema,
    /** Inclusive end, on `ingested_at`. Defaults to the moment the request starts. */
    until: LabTimestampSchema.optional(),
  })
  .refine((query) => !query.until || Date.parse(query.since) < Date.parse(query.until), {
    message: "'since' must be earlier than 'until'",
    path: ["since"],
  });

/** First line of the stream: the feature columns in order, and the resolved range. */
export interface LabTrainingMetaLine {
  type: "meta";
  /** `features.json`: feature names in model input order. */
  features: string[];
  since: string;
  until: string;
  /** Where replay starts reading, so the first snapshots see a full 60-minute window. */
  warmupFrom: string;
  /** Which scorer produced `ruleScore`: the TypeScript rules, the same ones live triage uses. */
  ruleScorer: "typescript_fallback_heuristic";
}

/** One per-IP profile snapshot, taken right after an ingest batch that touched the IP. */
export interface LabTrainingRowLine {
  type: "row";
  ip: string;
  /** The batch's `ingested_at` (UTC, microseconds): the snapshot time. */
  ts: string;
  hostId: string | null;
  ruleScore: number;
  features: Record<string, number>;
}

/** Last line. `complete: false` means the server hit its time budget: resume from `resumeSince`. */
export interface LabTrainingEndLine {
  type: "end";
  complete: boolean;
  resumeSince: string | null;
  rows: number;
  batches: number;
  events: number;
}

export type LabTrainingLine = LabTrainingMetaLine | LabTrainingRowLine | LabTrainingEndLine;

export const LabTrainingLineSchema = z.discriminatedUnion("type", [
  z.looseObject({
    type: z.literal("meta"),
    features: z.array(z.string()).min(1),
    since: z.string(),
    until: z.string(),
    warmupFrom: z.string(),
    ruleScorer: z.literal("typescript_fallback_heuristic"),
  }),
  z.looseObject({
    type: z.literal("row"),
    ip: z.string(),
    ts: z.string(),
    hostId: z.string().nullable(),
    ruleScore: z.number(),
    features: z.record(z.string(), z.number()),
  }),
  z.looseObject({
    type: z.literal("end"),
    complete: z.boolean(),
    resumeSince: z.string().nullable(),
    rows: z.number(),
    batches: z.number(),
    events: z.number(),
  }),
]) satisfies z.ZodType<LabTrainingLine>;

export const ListMitigationsQuerySchema = z.object({
  target_ip: IpSchema.optional(),
  action: MitigationActionSchema.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

// ---------------------------------------------------------------------------
// Personal access tokens (management API / CLI credentials)
// ---------------------------------------------------------------------------

/** `read` tokens may only call GET endpoints; `write` tokens act with the user's full role. */
export const PersonalTokenScopeSchema = z.enum(["read", "write"]);
export type PersonalTokenScope = z.infer<typeof PersonalTokenScopeSchema>;

export const PERSONAL_TOKEN_MAX_EXPIRY_DAYS = 365;

export const CreatePersonalTokenSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Token name is required")
      .max(120, "Token name must be at most 120 characters"),
    scope: PersonalTokenScopeSchema,
    expires_in_days: z
      .number()
      .int()
      .min(1)
      .max(PERSONAL_TOKEN_MAX_EXPIRY_DAYS)
      .nullable()
      .optional(),
  })
  .strict();
export type CreatePersonalTokenBody = z.infer<typeof CreatePersonalTokenSchema>;

/** Device-code flow client: `agent` mints a host ingest API key, `cli` a personal write token. */
export const DeviceAuthClientSchema = z.enum(["agent", "cli"]);
export type DeviceAuthClient = z.infer<typeof DeviceAuthClientSchema>;

export interface ApiPersonalToken {
  id: string;
  userId: string;
  organizationId: string;
  name: string;
  scope: PersonalTokenScope;
  tokenPrefix: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface ApiCreatedPersonalToken extends ApiPersonalToken {
  token: string;
}

export type ApiAuthCredential =
  | { kind: "session" }
  | {
      kind: "personal_token";
      tokenId: string;
      scope: PersonalTokenScope;
      expiresAt: string | null;
    };

export interface ApiWhoami {
  userId: string;
  email: string | null;
  organizationId: string;
  organizationName: string | null;
  role: string;
  credential: ApiAuthCredential;
}

// ---------------------------------------------------------------------------
// Response schemas (validated by the management CLI). Each is tied to its wire DTO with
// `satisfies`, so a DTO change that the schema doesn't follow fails type-checking. Objects are
// loose: new fields the API adds pass through untouched.
// ---------------------------------------------------------------------------

const NullableString = z.string().nullable();
const NullableNumber = z.number().nullable();

export const TimelineDigestEntrySchema = z.looseObject({
  timestamp: z.string(),
  layer: LogSourceLayerSchema,
  serviceName: NullableString,
  action: NullableString,
  outcome: NullableString,
  statusCode: NullableNumber,
  dstPort: NullableNumber,
  endpoint: NullableString,
  summary: z.string(),
}) satisfies z.ZodType<TimelineDigestEntry>;

export const ApiIncidentSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  attackerIp: z.string(),
  status: IncidentStatusSchema,
  riskScore: z.number(),
  severity: IncidentSeveritySchema,
  layersTouched: z.array(z.string()),
  mitreTactics: z.array(z.string()),
  mitreTechniques: z.array(z.string()),
  title: z.string(),
  aiStoryline: NullableString,
  remediationSteps: z.array(z.string()),
  analysisSource: IncidentAnalysisSourceSchema.nullable(),
  // The defaults let a newer dashboard or CLI read an API that doesn't send these yet.
  ruleScore: NullableNumber.default(null),
  modelScore: NullableNumber.default(null),
  flaggedBy: IncidentFlaggedBySchema.nullable().default(null),
  timelineDigest: z.array(TimelineDigestEntrySchema),
  eventCount: z.number(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  resolvedAt: NullableString,
  resolvedBy: NullableString,
  createdAt: z.string(),
  updatedAt: z.string(),
}) satisfies z.ZodType<ApiIncident>;

export const ApiIpProfileSchema = z.looseObject({
  organizationId: z.string(),
  ip: z.string(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  totalEvents: z.number(),
  counters: z.looseObject({
    firewallBlocks: z.number(),
    httpResponses: z.number().optional(),
    http4xx: z.number(),
    http5xx: z.number(),
    authFailures: z.number(),
    authSuccesses: z.number(),
    appErrors: z.number(),
  }),
  layersTouched: z.array(LogSourceLayerSchema),
  targetedPorts: z.array(z.number()),
  targetedPaths: z.array(z.string()),
  targetedUsernames: z.array(z.string()),
  targetedHosts: z.array(z.string()),
  timeline: z.array(TimelineDigestEntrySchema),
}) satisfies z.ZodType<ApiIpProfile>;

export const ApiNormalizedLogSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  hostId: NullableString,
  incidentId: NullableString,
  timestamp: z.string(),
  ingestedAt: z.string(),
  sourceLayer: LogSourceLayerSchema,
  serviceName: NullableString,
  srcIp: NullableString,
  srcPort: NullableNumber,
  dstIp: NullableString,
  dstPort: NullableNumber,
  username: NullableString,
  httpMethod: NullableString,
  endpoint: NullableString,
  statusCode: NullableNumber,
  action: NullableString,
  outcome: NullableString,
  severityInitial: NullableString,
  rawMessage: NullableString,
  rawData: z.record(z.string(), z.unknown()).nullable(),
}) satisfies z.ZodType<ApiNormalizedLog>;

export const ApiIncidentDetailSchema = z.looseObject({
  incident: ApiIncidentSchema,
  recentLogs: z.array(ApiNormalizedLogSchema),
  ipProfile: ApiIpProfileSchema.nullable(),
}) satisfies z.ZodType<ApiIncidentDetail>;

export const ApiLogsResponseSchema = z.looseObject({
  logs: z.array(ApiNormalizedLogSchema),
  total: z.number(),
  limit: z.number(),
  offset: z.number(),
  nextCursor: NullableString.optional(),
}) satisfies z.ZodType<ApiLogsResponse>;

export const ApiHostSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  hostKey: z.string(),
  hostname: z.string(),
  ipAddress: NullableString,
  osInfo: NullableString,
  agentVersion: NullableString,
  status: HostStatusSchema,
  lastLogAt: NullableString,
  lastSeenAt: NullableString,
  createdAt: z.string(),
}) satisfies z.ZodType<ApiHost>;

export const ApiMitigationSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  incidentId: NullableString,
  targetIp: z.string(),
  action: MitigationActionSchema,
  triggerSource: MitigationTriggerSourceSchema,
  durationMinutes: NullableNumber,
  expiresAt: NullableString,
  triggeredBy: NullableString,
  createdAt: z.string(),
}) satisfies z.ZodType<ApiMitigation>;

export const ApiMitigationDeliverySchema = z.looseObject({
  id: z.string(),
  mitigationId: z.string(),
  hostId: z.string(),
  status: MitigationDeliveryStatusSchema,
  errorMessage: NullableString,
  appliedAt: NullableString,
  updatedAt: z.string(),
}) satisfies z.ZodType<ApiMitigationDelivery>;

export const ApiMitigationWithDeliveriesSchema = z.looseObject({
  mitigation: ApiMitigationSchema,
  deliveries: z.array(ApiMitigationDeliverySchema),
}) satisfies z.ZodType<ApiMitigationWithDeliveries>;

export const ApiAllowlistSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  cidr: z.string(),
  label: z.string(),
  createdBy: NullableString,
  createdAt: z.string(),
}) satisfies z.ZodType<ApiAllowlist>;

export const ApiKeyMetadataSchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  name: z.string(),
  keyPrefix: z.string(),
  lastUsedAt: NullableString,
  revokedAt: NullableString,
  createdBy: NullableString,
  createdAt: z.string(),
}) satisfies z.ZodType<ApiKeyMetadata>;

/** POST /api-keys returns the metadata subset plus the raw key (no lastUsedAt/revokedAt). */
export const ApiCreatedKeySchema = z.looseObject({
  id: z.string(),
  organizationId: z.string(),
  name: z.string(),
  keyPrefix: z.string(),
  apiKey: z.string(),
  createdBy: NullableString,
  createdAt: z.string(),
});

export const ApiOrganizationSettingsSchema = z.looseObject({
  organizationId: z.string(),
  autoBlockEnabled: z.boolean(),
  autoBlockThreshold: z.number(),
  defaultBlockDurationMin: z.number(),
  customFieldMappings: z.record(z.string(), z.array(z.string())),
  noiseFilterEnabled: z.boolean(),
  noiseFilterRules: z.looseObject({
    ignorePaths: z.array(z.string()).optional(),
    ignoreExtensions: z.array(z.string()).optional(),
    dropLevels: z.array(z.string()).optional(),
  }),
  createdAt: NullableString,
  updatedAt: NullableString,
});

export const ApiResetTelemetrySchema = z.looseObject({
  cleared: z.literal(true),
  logsDeleted: z.number(),
  incidentsDeleted: z.number(),
  mitigationsDeleted: z.number(),
});

export const ApiPersonalTokenSchema = z.looseObject({
  id: z.string(),
  userId: z.string(),
  organizationId: z.string(),
  name: z.string(),
  scope: PersonalTokenScopeSchema,
  tokenPrefix: z.string(),
  lastUsedAt: NullableString,
  expiresAt: NullableString,
  revokedAt: NullableString,
  createdAt: z.string(),
}) satisfies z.ZodType<ApiPersonalToken>;

export const ApiCreatedPersonalTokenSchema = ApiPersonalTokenSchema.extend({
  token: z.string(),
}) satisfies z.ZodType<ApiCreatedPersonalToken>;

export const ApiWhoamiSchema = z.looseObject({
  userId: z.string(),
  email: NullableString,
  organizationId: z.string(),
  organizationName: NullableString,
  role: z.string(),
  credential: z.discriminatedUnion("kind", [
    z.looseObject({ kind: z.literal("session") }),
    z.looseObject({
      kind: z.literal("personal_token"),
      tokenId: z.string(),
      scope: PersonalTokenScopeSchema,
      expiresAt: NullableString,
    }),
  ]),
}) satisfies z.ZodType<ApiWhoami>;

export const ApiHealthSchema = z.looseObject({
  status: z.string(),
  database: NullableString,
  serverTime: NullableString,
  postgresVersion: NullableString,
  branch: NullableString,
  redis: z.string(),
});

export const DeviceAuthStartResponseSchema = z.looseObject({
  device_code: z.string(),
  user_code: z.string(),
  verification_uri: z.string(),
  verification_uri_complete: z.string(),
  expires_in: z.number(),
  interval: z.number(),
});

/** Poll response for `client: "cli"` device logins. */
export const DeviceAuthCliPollResponseSchema = z.union([
  z.looseObject({ status: z.literal("pending"), interval: z.number() }),
  z.looseObject({ status: z.literal("denied") }),
  z.looseObject({ status: z.literal("expired") }),
  z.looseObject({
    status: z.literal("approved"),
    client: z.literal("cli"),
    token: z.string(),
    token_id: z.string(),
    scope: PersonalTokenScopeSchema,
    organization_id: z.string(),
    hostname: z.string(),
  }),
]);
