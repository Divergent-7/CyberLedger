import type { Server as HttpServer } from "node:http";
import { isIP } from "node:net";

import {
  Injectable,
  Logger,
  type OnApplicationBootstrap,
  type OnModuleDestroy,
  Optional,
} from "@nestjs/common";
import { HttpAdapterHost } from "@nestjs/core";
import { and, eq, sql } from "drizzle-orm";
import { type Namespace, Server, type Socket } from "socket.io";
import { z } from "zod";

import { ApiKeyGuard } from "../auth/api-key.guard.js";
import { extractSingleHeader, type VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { DatabaseService } from "../database/database.service.js";
import { hosts, type MitigationRow } from "../database/schema.js";
import { MitigationsService } from "../soar/mitigations.service.js";
import { RealtimeBusService } from "./realtime-bus.service.js";
import { type RealtimeEvent, toAgentMitigateCommand } from "./realtime.events.js";

export const DASHBOARD_NAMESPACE = "/dashboard";
export const AGENT_NAMESPACE = "/agent";
const DEFAULT_MITIGATE_ACK_TIMEOUT_MS = 5_000;

const BEARER_PATTERN = /^Bearer\s+(\S+)$/i;

const AgentHandshakeSchema = z.object({
  hostname: z.string().trim().min(1).max(255),
  hostKey: z.string().trim().min(1).max(255).optional(),
  hostIp: z
    .string()
    .trim()
    .refine((value) => isIP(value) !== 0, "Invalid host IP")
    .nullable()
    .optional(),
  osInfo: z.string().trim().max(255).nullable().optional(),
  agentVersion: z.string().trim().max(120).nullable().optional(),
});

const AgentAckSchema = z.object({
  status: z.enum(["applied", "failed"]),
  error: z.string().max(1_000).nullable().optional(),
});

interface DashboardSocketData {
  user?: VerifiedUserAuth;
}

interface AgentSocketData {
  agent?: {
    readonly organizationId: string;
    readonly hostId: string;
    readonly hostKey: string;
    readonly hostname: string;
  };
}

export function dashboardOrgRoom(organizationId: string): string {
  return `org:${organizationId}`;
}

function hostMapKey(organizationId: string, hostId: string): string {
  return `${organizationId}:${hostId}`;
}

function readHandshakeString(
  auth: Record<string, unknown>,
  headers: Record<string, string | string[] | undefined>,
  authKey: string,
  headerKey: string,
): string | null {
  const fromAuth = auth[authKey];
  if (typeof fromAuth === "string" && fromAuth.trim().length > 0) {
    return fromAuth.trim();
  }
  return extractSingleHeader(headers, headerKey);
}

@Injectable()
export class RealtimeGatewayService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger(RealtimeGatewayService.name);
  private readonly hostSockets = new Map<string, Set<Socket>>();
  private readonly ackTimeoutMs = DEFAULT_MITIGATE_ACK_TIMEOUT_MS;
  private io: Server | null = null;
  private dashboardNs: Namespace | null = null;
  private unsubscribeBus: (() => void) | null = null;

  constructor(
    private readonly neonAuthGuard: NeonAuthGuard,
    private readonly apiKeyGuard: ApiKeyGuard,
    private readonly database: DatabaseService,
    private readonly mitigations: MitigationsService,
    private readonly realtimeBus: RealtimeBusService,
    @Optional() private readonly httpAdapterHost?: HttpAdapterHost,
  ) {}

  onApplicationBootstrap(): void {
    const httpServer = this.httpAdapterHost?.httpAdapter?.getHttpServer() as HttpServer | undefined;
    if (!httpServer) {
      return;
    }
    this.attachToHttpServer(httpServer);
  }

  attachToHttpServer(httpServer: HttpServer): Server {
    if (this.io) {
      return this.io;
    }

    const io = new Server(httpServer, {
      cors: {
        origin: true,
        credentials: true,
      },
    });
    this.io = io;

    this.configureDashboardNamespace(io.of(DASHBOARD_NAMESPACE));
    this.configureAgentNamespace(io.of(AGENT_NAMESPACE));

    this.unsubscribeBus = this.realtimeBus.subscribe((event) => this.handleRealtimeEvent(event));
    this.logger.log(
      `Socket.io namespaces "${DASHBOARD_NAMESPACE}" and "${AGENT_NAMESPACE}" attached`,
    );

    return io;
  }

  async onModuleDestroy(): Promise<void> {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }

    this.hostSockets.clear();
    this.dashboardNs = null;

    const io = this.io;
    this.io = null;
    if (io) {
      await io.close();
    }
  }

  private configureDashboardNamespace(namespace: Namespace): void {
    this.dashboardNs = namespace;

    namespace.use((socket, next) => {
      void this.authenticateDashboardSocket(socket)
        .then((user) => {
          (socket.data as DashboardSocketData).user = user;
          next();
        })
        .catch((error: unknown) => {
          next(new Error(error instanceof Error ? error.message : "Unauthorized"));
        });
    });

    namespace.on("connection", (socket) => {
      const user = (socket.data as DashboardSocketData).user;
      if (!user) {
        socket.disconnect(true);
        return;
      }

      void socket.join(dashboardOrgRoom(user.organizationId));
      this.logger.debug(
        `Dashboard operator ${user.userId} joined room ${dashboardOrgRoom(user.organizationId)}`,
      );
    });
  }

  private configureAgentNamespace(namespace: Namespace): void {
    namespace.use((socket, next) => {
      void this.authenticateAgentSocket(socket)
        .then((agent) => {
          (socket.data as AgentSocketData).agent = agent;
          next();
        })
        .catch((error: unknown) => {
          next(new Error(error instanceof Error ? error.message : "Unauthorized"));
        });
    });

    namespace.on("connection", (socket) => {
      const agent = (socket.data as AgentSocketData).agent;
      if (!agent) {
        socket.disconnect(true);
        return;
      }

      const key = hostMapKey(agent.organizationId, agent.hostId);
      const existingSet = this.hostSockets.get(key) ?? new Set<Socket>();
      existingSet.add(socket);
      this.hostSockets.set(key, existingSet);

      void this.realtimeBus.publish({
        type: "host:status",
        organizationId: agent.organizationId,
        hostId: agent.hostId,
        hostKey: agent.hostKey,
        hostname: agent.hostname,
        status: "online",
        lastSeenAt: new Date().toISOString(),
      });

      void this.replayPendingDeliveries(socket, agent.organizationId, agent.hostId);

      socket.on("heartbeat", (ack?: (response: { ok: boolean; server_time: string }) => void) => {
        void this.touchHostOnline(agent.organizationId, agent.hostId).finally(() => {
          if (typeof ack === "function") {
            ack({ ok: true, server_time: new Date().toISOString() });
          }
        });
      });

      socket.on("disconnect", () => {
        const set = this.hostSockets.get(key);
        if (set) {
          set.delete(socket);
          if (set.size === 0) {
            this.hostSockets.delete(key);
            void this.markHostOffline(agent);
          }
        }
      });
    });
  }

  private async authenticateDashboardSocket(socket: Socket): Promise<VerifiedUserAuth> {
    const auth = (socket.handshake.auth ?? {}) as Record<string, unknown>;
    const headers = socket.handshake.headers as Record<string, string | string[] | undefined>;

    let token =
      typeof auth.token === "string" && auth.token.trim().length > 0 ? auth.token.trim() : null;
    if (!token) {
      const authHeader = extractSingleHeader(headers, "authorization");
      const match = authHeader ? BEARER_PATTERN.exec(authHeader) : null;
      token = match?.[1] ?? null;
    }

    if (!token) {
      throw new Error("Missing Bearer token");
    }

    const headerOrgId = readHandshakeString(auth, headers, "organizationId", "x-organization-id");
    return this.neonAuthGuard.verifyTokenAndOrg(token, headerOrgId);
  }

  private async authenticateAgentSocket(
    socket: Socket,
  ): Promise<NonNullable<AgentSocketData["agent"]>> {
    const auth = (socket.handshake.auth ?? {}) as Record<string, unknown>;
    const headers = socket.handshake.headers as Record<string, string | string[] | undefined>;

    const rawApiKey = readHandshakeString(auth, headers, "apiKey", "x-api-key");
    if (!rawApiKey) {
      throw new Error("Missing API key");
    }

    const verifiedKey = await this.apiKeyGuard.verifyRawKey(rawApiKey);

    const parsedHandshake = AgentHandshakeSchema.safeParse({
      hostname: readHandshakeString(auth, headers, "hostname", "x-host-name"),
      hostKey: readHandshakeString(auth, headers, "hostKey", "x-host-key") ?? undefined,
      hostIp: readHandshakeString(auth, headers, "hostIp", "x-host-ip"),
      osInfo: readHandshakeString(auth, headers, "osInfo", "x-os-info"),
      agentVersion: readHandshakeString(auth, headers, "agentVersion", "x-agent-version"),
    });

    if (!parsedHandshake.success) {
      throw new Error("Invalid agent handshake metadata: hostname is required");
    }

    const hostname = parsedHandshake.data.hostname;
    const hostKey = (parsedHandshake.data.hostKey ?? hostname).toLowerCase();

    const [host] = await this.database.db
      .insert(hosts)
      .values({
        organizationId: verifiedKey.organizationId,
        hostKey,
        hostname,
        ipAddress: parsedHandshake.data.hostIp ?? null,
        osInfo: parsedHandshake.data.osInfo ?? null,
        agentVersion: parsedHandshake.data.agentVersion ?? null,
        status: "online",
        lastSeenAt: sql`NOW()`,
      })
      .onConflictDoUpdate({
        target: [hosts.organizationId, hosts.hostKey],
        set: {
          hostname: sql`EXCLUDED.hostname`,
          ipAddress: sql`COALESCE(EXCLUDED.ip_address, ${hosts.ipAddress})`,
          osInfo: sql`COALESCE(EXCLUDED.os_info, ${hosts.osInfo})`,
          agentVersion: sql`COALESCE(EXCLUDED.agent_version, ${hosts.agentVersion})`,
          status: "online",
          lastSeenAt: sql`NOW()`,
        },
      })
      .returning({ id: hosts.id });

    if (!host) {
      throw new Error(`Failed to register host "${hostKey}"`);
    }

    return {
      organizationId: verifiedKey.organizationId,
      hostId: host.id,
      hostKey,
      hostname,
    };
  }

  private async handleRealtimeEvent(event: RealtimeEvent): Promise<void> {
    const room = dashboardOrgRoom(event.organizationId);

    switch (event.type) {
      case "incident:upserted":
        this.dashboardNs?.to(room).emit("incident:upserted", {
          created: event.created,
          incident: event.incident,
        });
        return;

      case "mitigation:delivery_updated":
        this.dashboardNs?.to(room).emit("mitigation:delivery_updated", event.delivery);
        return;

      case "host:status":
        this.dashboardNs?.to(room).emit("host:status", {
          hostId: event.hostId,
          hostKey: event.hostKey,
          hostname: event.hostname,
          status: event.status,
          lastSeenAt: event.lastSeenAt,
        });
        return;

      case "logs:ingested":
        this.dashboardNs?.to(room).emit("logs:ingested", {
          logs: event.logs,
        });
        return;

      case "mitigation:created": {
        this.dashboardNs?.to(room).emit("mitigation:created", {
          mitigation: event.mitigation,
          deliveries: event.deliveries,
        });

        await Promise.all(
          event.deliveries.map(async (delivery) => {
            const sockets = this.hostSockets.get(hostMapKey(event.organizationId, delivery.hostId));
            const targetSocket = sockets ? sockets.values().next().value : undefined;
            if (!targetSocket) {
              return;
            }
            await this.dispatchMitigationToSocket(
              targetSocket,
              event.organizationId,
              delivery.hostId,
              event.mitigation,
              delivery.id,
            );
          }),
        );
      }
    }
  }

  private async replayPendingDeliveries(
    socket: Socket,
    organizationId: string,
    hostId: string,
  ): Promise<void> {
    try {
      const pending = await this.mitigations.getPendingDeliveriesForHost(organizationId, hostId);
      for (const item of pending) {
        if (!socket.connected) {
          break;
        }
        await this.dispatchMitigationToSocket(
          socket,
          organizationId,
          hostId,
          item.mitigation,
          item.delivery.id,
        );
      }
    } catch (error) {
      this.logger.warn(
        `Failed to replay pending mitigations for host ${hostId}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  private async dispatchMitigationToSocket(
    socket: Socket,
    organizationId: string,
    hostId: string,
    mitigation: MitigationRow,
    deliveryId: string,
  ): Promise<void> {
    const command = toAgentMitigateCommand(mitigation, deliveryId);

    try {
      const rawAck: unknown = await socket
        .timeout(this.ackTimeoutMs)
        .emitWithAck("mitigate", command);

      const parsedAck = AgentAckSchema.safeParse(rawAck);
      if (!parsedAck.success) {
        this.logger.warn(
          `Received malformed mitigation ACK from host ${hostId} for mitigation ${mitigation.id}`,
        );
        await this.mitigations.recordDeliveryOutcome(organizationId, hostId, mitigation.id, {
          status: "failed",
          errorMessage: "Malformed mitigation ACK from agent",
        });
        return;
      }

      await this.mitigations.recordDeliveryOutcome(organizationId, hostId, mitigation.id, {
        status: parsedAck.data.status,
        errorMessage: parsedAck.data.error ?? null,
      });
    } catch (error) {
      // Leave delivery as "pending" on timeout/disconnect so reconnect replay enforces it.
      this.logger.warn(
        `Mitigation ${mitigation.id} ACK timed out or failed on host ${hostId}; keeping pending for replay: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  private async touchHostOnline(organizationId: string, hostId: string): Promise<void> {
    try {
      await this.database.db
        .update(hosts)
        .set({ status: "online", lastSeenAt: sql`NOW()` })
        .where(and(eq(hosts.id, hostId), eq(hosts.organizationId, organizationId)));
    } catch (error) {
      this.logger.warn(
        `Failed to update heartbeat for host ${hostId}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  private async markHostOffline(agent: NonNullable<AgentSocketData["agent"]>): Promise<void> {
    try {
      await this.database.db
        .update(hosts)
        .set({ status: "offline", lastSeenAt: sql`NOW()` })
        .where(and(eq(hosts.id, agent.hostId), eq(hosts.organizationId, agent.organizationId)));

      await this.realtimeBus.publish({
        type: "host:status",
        organizationId: agent.organizationId,
        hostId: agent.hostId,
        hostKey: agent.hostKey,
        hostname: agent.hostname,
        status: "offline",
        lastSeenAt: new Date().toISOString(),
      });
    } catch (error) {
      this.logger.warn(
        `Failed to mark host ${agent.hostId} offline: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
}
