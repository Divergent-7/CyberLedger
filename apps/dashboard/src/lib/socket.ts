import { io, type Socket } from "socket.io-client";

import { API_URL } from "@/lib/api";
import type {
  ApiIncident,
  ApiMitigation,
  ApiMitigationDelivery,
  ApiNormalizedLog,
  HostStatus,
} from "@/lib/types";

export type SocketConnectionState = "connecting" | "connected" | "disconnected";

export interface IncidentUpsertedPayload {
  created: boolean;
  incident: ApiIncident;
}

export interface MitigationCreatedPayload {
  mitigation: ApiMitigation;
  deliveries: ApiMitigationDelivery[];
}

export interface HostStatusPayload {
  hostId: string;
  hostKey: string;
  hostname: string;
  status: HostStatus;
  lastSeenAt: string;
}

export interface LogsIngestedPayload {
  logs: ApiNormalizedLog[];
}

export interface DashboardSocketHandlers {
  onStatusChange: (status: SocketConnectionState) => void;
  onIncidentUpserted: (payload: IncidentUpsertedPayload) => void;
  onMitigationCreated: (payload: MitigationCreatedPayload) => void;
  onMitigationDeliveryUpdated: (delivery: ApiMitigationDelivery) => void;
  onHostStatus: (payload: HostStatusPayload) => void;
  onLogsIngested: (payload: LogsIngestedPayload) => void;
}

export function connectDashboardSocket(
  token: string,
  organizationId: string,
  handlers: DashboardSocketHandlers,
): () => void {
  handlers.onStatusChange("connecting");

  const socket: Socket = io(`${API_URL}/dashboard`, {
    auth: {
      token,
      organizationId,
    },
    transports: ["websocket", "polling"],
    reconnection: true,
    reconnectionDelay: 1_500,
    reconnectionDelayMax: 10_000,
  });

  socket.on("connect", () => {
    handlers.onStatusChange("connected");
  });

  socket.on("disconnect", () => {
    handlers.onStatusChange("disconnected");
  });

  socket.on("connect_error", () => {
    handlers.onStatusChange("disconnected");
  });

  socket.on("incident:upserted", (payload: IncidentUpsertedPayload) => {
    handlers.onIncidentUpserted(payload);
  });

  socket.on("mitigation:created", (payload: MitigationCreatedPayload) => {
    handlers.onMitigationCreated(payload);
  });

  socket.on("mitigation:delivery_updated", (delivery: ApiMitigationDelivery) => {
    handlers.onMitigationDeliveryUpdated(delivery);
  });

  socket.on("host:status", (payload: HostStatusPayload) => {
    handlers.onHostStatus(payload);
  });

  socket.on("logs:ingested", (payload: LogsIngestedPayload) => {
    handlers.onLogsIngested(payload);
  });

  return () => {
    socket.removeAllListeners();
    socket.disconnect();
  };
}
