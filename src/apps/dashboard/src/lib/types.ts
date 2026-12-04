export type TabId =
  | "overview"
  | "incidents"
  | "feed"
  | "blocked"
  | "servers"
  | "api-keys"
  | "allowlists"
  | "settings";

export type TimeRange = "1h" | "24h" | "7d";
export type FeedTone = "ok" | "warn" | "bad" | "block";
export type LogSourceLayer = "firewall" | "nginx" | "custom_app" | "linux_auth";
export type IncidentStatus = "open" | "mitigated" | "resolved" | "false_positive";
export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type HostStatus = "online" | "offline";
export type MitigationAction = "block" | "unblock";
export type MitigationTriggerSource = "auto_soar" | "manual_operator" | "auto_expiry";
export type MitigationDeliveryStatus = "pending" | "applied" | "failed";

export interface AuthUser {
  id: string;
  email: string;
  name?: string | null;
  emailVerified?: boolean;
  createdAt?: string | null;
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
  userCode: string;
  hostname: string;
  osInfo: string | null;
  expiresAt: string;
}

export type ApiDevicePairingDecision =
  | {
      status: "approved";
      userCode: string;
      hostname: string;
      apiKeyId: string;
      organizationId: string;
    }
  | {
      status: "denied";
      userCode: string;
      hostname: string;
    };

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

export interface TrafficPoint {
  t: string;
  events: number;
  threats: number;
}

export interface AttackVector {
  name: string;
  mitre: string;
  count: number;
  color: string;
}

export interface FeedRow {
  id: string;
  ts: string;
  cls: FeedTone;
  ip: string;
  msg: string;
  tag: string;
  layer?: LogSourceLayer;
  hostName?: string;
  isNew: boolean;
}
