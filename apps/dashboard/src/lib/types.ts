import type { LogSourceLayer } from "@cyberledger/contracts";

export type {
  ApiAllowlist,
  ApiCreatedKey,
  ApiCreatedPersonalToken,
  ApiDevicePairingDecision,
  ApiDevicePairingLookup,
  ApiHost,
  ApiIncident,
  ApiIncidentDetail,
  ApiIpProfile,
  ApiKeyMetadata,
  ApiLogsResponse,
  ApiMitigation,
  ApiMitigationDelivery,
  ApiMitigationWithDeliveries,
  ApiNormalizedLog,
  ApiOrganizationSettings,
  ApiPersonalToken,
  AuthUser,
  CustomFieldMappings,
  DevicePairingStatus,
  HostStatus,
  IncidentAnalysisSource,
  IncidentSeverity,
  IncidentStatus,
  LogSourceLayer,
  MitigationAction,
  MitigationDeliveryStatus,
  MitigationTriggerSource,
  NoiseFilterRules,
  PersonalTokenScope,
  SessionResponse,
  TimelineDigestEntry,
  UserOrganization,
} from "@cyberledger/contracts";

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

export interface LogsQueryFilter {
  range: TimeRange;
  hostId: string;
  layerFilter: LogSourceLayer | "all";
  query: string;
}
export type FeedTone = "ok" | "warn" | "bad" | "block";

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
