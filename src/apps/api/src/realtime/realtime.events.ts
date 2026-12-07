import type {
  HostRow,
  IncidentRow,
  MitigationDeliveryRow,
  MitigationRow,
  NormalizedLogRow,
} from "../database/schema.js";

export type RealtimeEvent =
  | {
      readonly type: "incident:upserted";
      readonly organizationId: string;
      readonly created: boolean;
      readonly incident: IncidentRow;
    }
  | {
      readonly type: "mitigation:created";
      readonly organizationId: string;
      readonly mitigation: MitigationRow;
      readonly deliveries: MitigationDeliveryRow[];
    }
  | {
      readonly type: "mitigation:delivery_updated";
      readonly organizationId: string;
      readonly delivery: MitigationDeliveryRow;
    }
  | {
      readonly type: "host:status";
      readonly organizationId: string;
      readonly hostId: string;
      readonly hostKey: string;
      readonly hostname: string;
      readonly status: HostRow["status"];
      readonly lastSeenAt: string;
    }
  | {
      readonly type: "logs:ingested";
      readonly organizationId: string;
      readonly logs: NormalizedLogRow[];
    };

export interface AgentMitigateCommand {
  readonly mitigation_id: string;
  readonly delivery_id: string;
  readonly action: MitigationRow["action"];
  readonly target_ip: string;
  readonly duration_minutes: number | null;
  readonly expires_at: string | null;
  readonly issued_at: string;
}

export interface AgentMitigateAck {
  readonly status: "applied" | "failed";
  readonly error?: string | null;
}

export function toAgentMitigateCommand(
  mitigation: MitigationRow,
  deliveryId: string,
): AgentMitigateCommand {
  return {
    mitigation_id: mitigation.id,
    delivery_id: deliveryId,
    action: mitigation.action,
    target_ip: mitigation.targetIp,
    duration_minutes: mitigation.durationMinutes ?? null,
    expires_at: mitigation.expiresAt ? new Date(mitigation.expiresAt).toISOString() : null,
    issued_at: new Date(mitigation.createdAt).toISOString(),
  };
}
