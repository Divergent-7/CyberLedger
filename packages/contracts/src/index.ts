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

export function isValidIp(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("/")) {
    return false;
  }
  return ipaddr.isValid(trimmed);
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
    if (!ipaddr.isValid(trimmed)) {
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
  if (!/^\d{1,3}$/.test(prefixRaw) || !ipaddr.isValid(addressPart)) {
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
 * Which scorer produced an incident's current title/storyline/remediation.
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
    limit: z.coerce.number().int().min(1).max(200).default(50),
    offset: z.coerce.number().int().min(0).default(0),
  })
  .refine((query) => !query.from || !query.to || query.from.getTime() <= query.to.getTime(), {
    message: "'from' must be earlier than or equal to 'to'",
    path: ["from"],
  });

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
