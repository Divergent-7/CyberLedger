import { describe, expect, it } from "bun:test";
import { createServer, type Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";

import { io as createClient, type Socket as ClientSocket } from "socket.io-client";

import type { ApiKeyPrefix } from "../auth/api-key.crypto.js";
import type { ApiKeyGuard } from "../auth/api-key.guard.js";
import type { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import type * as schema from "../database/schema.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { HostsService } from "../hosts/hosts.service.js";
import type { RedisService } from "../redis/redis.service.js";
import type { MitigationsService, PendingHostDelivery } from "../soar/mitigations.service.js";
import { RealtimeBusService } from "./realtime-bus.service.js";
import type { AgentMitigateCommand } from "./realtime.events.js";
import {
  AGENT_NAMESPACE,
  DASHBOARD_NAMESPACE,
  RealtimeGatewayService,
} from "./realtime.gateway.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG_ID = "99999999-9999-4999-8999-999999999999";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";
const MITIGATION_REPLAY_ID = "019a4f30-7c1b-7000-8000-000000000501";
const MITIGATION_LIVE_ID = "019a4f30-7c1b-7000-8000-000000000502";
const DELIVERY_REPLAY_ID = "019a4f30-7c1b-7000-8000-000000000601";
const DELIVERY_LIVE_ID = "019a4f30-7c1b-7000-8000-000000000602";

function waitForEvent<T>(socket: ClientSocket, event: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onEvent = (payload: T) => {
      socket.off("connect_error", onError);
      resolve(payload);
    };
    const onError = (error: Error) => {
      socket.off(event, onEvent);
      reject(error);
    };
    socket.once(event, onEvent);
    socket.once("connect_error", onError);
  });
}

function waitForConnect(socket: ClientSocket): Promise<void> {
  if (socket.connected) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    const onConnect = () => {
      socket.off("connect_error", onError);
      resolve();
    };
    const onError = (error: Error) => {
      socket.off("connect", onConnect);
      reject(error);
    };
    socket.once("connect", onConnect);
    socket.once("connect_error", onError);
  });
}

function makeMitigation(id: string, targetIp: string): schema.MitigationRow {
  return {
    id,
    organizationId: ORG_ID,
    incidentId: null,
    targetIp,
    action: "block",
    triggerSource: "auto_soar",
    durationMinutes: 60,
    expiresAt: new Date("2026-12-03T19:10:00.000Z"),
    triggeredBy: null,
    createdAt: new Date("2026-12-03T18:10:00.000Z"),
  };
}

function makeDelivery(id: string, mitigationId: string): schema.MitigationDeliveryRow {
  return {
    id,
    mitigationId,
    hostId: HOST_ID,
    status: "pending",
    errorMessage: null,
    appliedAt: null,
    updatedAt: new Date("2026-12-03T18:10:00.000Z"),
  };
}

describe("RealtimeGatewayService (Socket.io /dashboard & /agent)", () => {
  it("authenticates /dashboard and /agent, replays pending mitigations, enforces emitWithAck, and broadcasts host status", async () => {
    const httpServer: HttpServer = createServer();
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const port = (httpServer.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const hostQueries: Array<{ text: string; values: unknown[] }> = [];
    const database = createTestDatabaseService((text, values) => {
      hostQueries.push({ text, values });
      if (text.startsWith('insert into "hosts"')) {
        return [[HOST_ID]];
      }
      return [];
    });
    const hostsService = new HostsService(database);

    const neonAuthGuard = {
      verifyTokenAndOrg(token: string, orgId: string | null) {
        if (token !== "valid-jwt") {
          return Promise.reject(new Error("Invalid token"));
        }
        return Promise.resolve({
          userId: USER_ID,
          email: "analyst@cyberledger.dev",
          organizationId: orgId ?? ORG_ID,
          role: "analyst",
        });
      },
    } as unknown as NeonAuthGuard;

    const apiKeyGuard = {
      verifyRawKey(rawKey: string) {
        if (rawKey !== "cl_live_valid") {
          return Promise.reject(new Error("Invalid API key"));
        }
        return Promise.resolve({
          keyId: "11111111-1111-4111-8111-111111111111",
          organizationId: ORG_ID,
          keyPrefix: "cl_live_12345678" as ApiKeyPrefix,
        });
      },
    } as unknown as ApiKeyGuard;

    const recordedOutcomes: Array<{
      organizationId: string;
      hostId: string;
      mitigationId: string;
      status: string;
    }> = [];
    let resolveReplayRecorded: (() => void) | undefined;
    const replayRecordedPromise = new Promise<void>((resolve) => {
      resolveReplayRecorded = resolve;
    });
    let resolveLiveRecorded: (() => void) | undefined;
    const liveRecordedPromise = new Promise<void>((resolve) => {
      resolveLiveRecorded = resolve;
    });

    const pendingReplay: PendingHostDelivery[] = [
      {
        mitigation: makeMitigation(MITIGATION_REPLAY_ID, "198.51.100.10"),
        delivery: makeDelivery(DELIVERY_REPLAY_ID, MITIGATION_REPLAY_ID),
      },
    ];

    const realtimeBus = new RealtimeBusService({
      getClient: () => null,
      createBlockingClient: () => null,
    } as unknown as RedisService);

    const mitigationsService = {
      backfillActiveBlockDeliveries: () => Promise.resolve(),
      getPendingDeliveriesForHost: () => Promise.resolve(pendingReplay),
      recordDeliveryOutcome(
        organizationId: string,
        hostId: string,
        mitigationId: string,
        outcome: { status: "applied" | "failed"; errorMessage?: string | null },
      ) {
        recordedOutcomes.push({ organizationId, hostId, mitigationId, status: outcome.status });
        if (mitigationId === MITIGATION_REPLAY_ID) {
          resolveReplayRecorded?.();
        }
        if (mitigationId === MITIGATION_LIVE_ID) {
          resolveLiveRecorded?.();
        }
        return Promise.resolve({
          ...makeDelivery(DELIVERY_LIVE_ID, mitigationId),
          status: outcome.status,
        });
      },
    } as unknown as MitigationsService;

    const gateway = new RealtimeGatewayService(
      neonAuthGuard,
      apiKeyGuard,
      hostsService,
      mitigationsService,
      realtimeBus,
    );
    gateway.attachToHttpServer(httpServer);

    const socketsToClose: ClientSocket[] = [];

    try {
      // 1. Unauthenticated /dashboard connection is rejected
      const badDashboard = createClient(`${baseUrl}${DASHBOARD_NAMESPACE}`, {
        transports: ["websocket"],
        reconnection: false,
      });
      socketsToClose.push(badDashboard);
      const authError = await new Promise<Error>((resolve) => {
        badDashboard.once("connect_error", resolve);
      });
      expect(authError.message).toContain("Missing Bearer token");

      // 2. Authenticated /dashboard connection receives org-scoped events only
      const dashboardClient = createClient(`${baseUrl}${DASHBOARD_NAMESPACE}`, {
        transports: ["websocket"],
        reconnection: false,
        auth: { token: "valid-jwt", organizationId: ORG_ID },
      });
      socketsToClose.push(dashboardClient);
      await waitForConnect(dashboardClient);

      const otherOrgEvents: unknown[] = [];
      dashboardClient.on("incident:upserted", (payload) => {
        otherOrgEvents.push(payload);
      });
      await realtimeBus.publish({
        type: "incident:upserted",
        organizationId: OTHER_ORG_ID,
        created: true,
        incident: {
          id: "019a4f30-7c1b-7000-8000-000000000999",
          organizationId: OTHER_ORG_ID,
          attackerIp: "198.51.100.99",
          status: "open",
          riskScore: 80,
          severity: "high",
          layersTouched: ["nginx"],
          mitreTactics: [],
          mitreTechniques: [],
          title: "Other tenant incident",
          aiStoryline: null,
          remediationSteps: [],
          analysisSource: "heuristic_fallback",
          ruleScore: 80,
          modelScore: null,
          flaggedBy: "rules",
          timelineDigest: [],
          eventCount: 1,
          firstSeenAt: new Date(),
          lastSeenAt: new Date(),
          resolvedAt: null,
          resolvedBy: null,
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      });

      // 3. Authenticated /agent connects -> broadcasts host online + replays pending mitigation with ACK
      const onlineStatusPromise = waitForEvent<{ hostId: string; status: string }>(
        dashboardClient,
        "host:status",
      );

      const receivedCommands: AgentMitigateCommand[] = [];
      const agentClient = createClient(`${baseUrl}${AGENT_NAMESPACE}`, {
        transports: ["websocket"],
        reconnection: false,
        auth: {
          apiKey: "cl_live_valid",
          hostname: "Prod-Edge-01",
          hostKey: "Prod-Edge-01",
          hostIp: "10.0.1.12",
          agentVersion: "0.1.0",
        },
      });
      socketsToClose.push(agentClient);

      agentClient.on(
        "mitigate",
        (command: AgentMitigateCommand, ack: (res: { status: "applied" | "failed" }) => void) => {
          receivedCommands.push(command);
          ack({ status: "applied" });
        },
      );

      await waitForConnect(agentClient);
      const onlineStatus = await onlineStatusPromise;
      expect(onlineStatus.hostId).toBe(HOST_ID);
      expect(onlineStatus.status).toBe("online");
      expect(otherOrgEvents).toHaveLength(0);

      await replayRecordedPromise;
      expect(receivedCommands[0]?.mitigation_id).toBe(MITIGATION_REPLAY_ID);
      expect(receivedCommands[0]?.target_ip).toBe("198.51.100.10");

      // 4. Live mitigation:created pushes to /dashboard and dispatches emitWithAck to /agent
      const liveMitigation = makeMitigation(MITIGATION_LIVE_ID, "203.0.113.45");
      const liveDelivery = makeDelivery(DELIVERY_LIVE_ID, MITIGATION_LIVE_ID);
      const dashboardMitigationPromise = waitForEvent<{ mitigation: schema.MitigationRow }>(
        dashboardClient,
        "mitigation:created",
      );

      await realtimeBus.publish({
        type: "mitigation:created",
        organizationId: ORG_ID,
        mitigation: liveMitigation,
        deliveries: [liveDelivery],
      });

      const dashboardPayload = await dashboardMitigationPromise;
      expect(dashboardPayload.mitigation.id).toBe(MITIGATION_LIVE_ID);

      await liveRecordedPromise;
      expect(recordedOutcomes).toEqual([
        {
          organizationId: ORG_ID,
          hostId: HOST_ID,
          mitigationId: MITIGATION_REPLAY_ID,
          status: "applied",
        },
        {
          organizationId: ORG_ID,
          hostId: HOST_ID,
          mitigationId: MITIGATION_LIVE_ID,
          status: "applied",
        },
      ]);

      // 5. Heartbeat updates host and acknowledges
      const heartbeatAck = (await agentClient.emitWithAck("heartbeat")) as {
        ok: boolean;
        server_time: string;
      };
      expect(heartbeatAck.ok).toBe(true);

      // 6. Agent disconnect marks host offline and broadcasts host:status offline
      const offlineStatusPromise = waitForEvent<{ hostId: string; status: string }>(
        dashboardClient,
        "host:status",
      );
      agentClient.disconnect();
      const offlineStatus = await offlineStatusPromise;
      expect(offlineStatus.hostId).toBe(HOST_ID);
      expect(offlineStatus.status).toBe("offline");
      const insertHostQuery = hostQueries.find((q) => q.text.startsWith('insert into "hosts"'));
      expect(insertHostQuery).toBeDefined();
      expect(insertHostQuery?.values[1]).toBe("prod-edge-01");
      expect(hostQueries.some((q) => q.text.startsWith('update "hosts"'))).toBe(true);
    } finally {
      for (const socket of socketsToClose) {
        socket.disconnect();
      }
      await gateway.onModuleDestroy();
      await realtimeBus.onModuleDestroy();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });

  it("gives a host enrolled after a block was issued that still-live block on connect", async () => {
    const httpServer: HttpServer = createServer();
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const port = (httpServer.address() as AddressInfo).port;

    const database = createTestDatabaseService((text) =>
      text.startsWith('insert into "hosts"') ? [[HOST_ID]] : [],
    );
    const apiKeyGuard = {
      verifyRawKey: () =>
        Promise.resolve({
          keyId: "11111111-1111-4111-8111-111111111111",
          organizationId: ORG_ID,
          keyPrefix: "cl_live_12345678" as ApiKeyPrefix,
        }),
    } as unknown as ApiKeyGuard;
    const realtimeBus = new RealtimeBusService({
      getClient: () => null,
      createBlockingClient: () => null,
    } as unknown as RedisService);

    // The block predates the host, so it only has a delivery for this host once backfilled.
    const liveBlock: PendingHostDelivery = {
      mitigation: makeMitigation(MITIGATION_REPLAY_ID, "198.51.100.10"),
      delivery: makeDelivery(DELIVERY_REPLAY_ID, MITIGATION_REPLAY_ID),
    };
    const backfilledHosts: string[] = [];
    let resolvePendingRead: ((pending: PendingHostDelivery[]) => void) | undefined;
    const pendingRead = new Promise<PendingHostDelivery[]>((resolve) => {
      resolvePendingRead = resolve;
    });
    let resolveRecorded: (() => void) | undefined;
    const recorded = new Promise<void>((resolve) => {
      resolveRecorded = resolve;
    });
    const mitigationsService = {
      backfillActiveBlockDeliveries: (_organizationId: string, hostId: string) => {
        backfilledHosts.push(hostId);
        return Promise.resolve();
      },
      getPendingDeliveriesForHost: (_organizationId: string, hostId: string) => {
        const pending = backfilledHosts.includes(hostId) ? [liveBlock] : [];
        resolvePendingRead?.(pending);
        return Promise.resolve(pending);
      },
      recordDeliveryOutcome: () => {
        resolveRecorded?.();
        return Promise.resolve(null);
      },
    } as unknown as MitigationsService;
    const gateway = new RealtimeGatewayService(
      {} as NeonAuthGuard,
      apiKeyGuard,
      new HostsService(database),
      mitigationsService,
      realtimeBus,
    );
    gateway.attachToHttpServer(httpServer);

    const receivedTargets: string[] = [];
    const agentClient = createClient(`http://127.0.0.1:${port}${AGENT_NAMESPACE}`, {
      transports: ["websocket"],
      reconnection: false,
      auth: { apiKey: "cl_live_valid", hostname: "new-edge-02", hostKey: "new-edge-02" },
    });
    agentClient.on(
      "mitigate",
      (command: AgentMitigateCommand, ack: (res: { status: "applied" }) => void) => {
        receivedTargets.push(command.target_ip);
        ack({ status: "applied" });
      },
    );

    try {
      await waitForConnect(agentClient);
      expect((await pendingRead).map((item) => item.mitigation.id)).toEqual([MITIGATION_REPLAY_ID]);
      await recorded;
      expect(receivedTargets).toEqual(["198.51.100.10"]);
    } finally {
      agentClient.disconnect();
      await gateway.onModuleDestroy();
      await realtimeBus.onModuleDestroy();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });

  it("sends a live mitigation to the host's newest agent socket, not the oldest", async () => {
    const httpServer: HttpServer = createServer();
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const port = (httpServer.address() as AddressInfo).port;
    const agentUrl = `http://127.0.0.1:${port}${AGENT_NAMESPACE}`;

    const database = createTestDatabaseService((text) =>
      text.startsWith('insert into "hosts"') ? [[HOST_ID]] : [],
    );
    const apiKeyGuard = {
      verifyRawKey: () =>
        Promise.resolve({
          keyId: "11111111-1111-4111-8111-111111111111",
          organizationId: ORG_ID,
          keyPrefix: "cl_live_12345678" as ApiKeyPrefix,
        }),
    } as unknown as ApiKeyGuard;
    const realtimeBus = new RealtimeBusService({
      getClient: () => null,
      createBlockingClient: () => null,
    } as unknown as RedisService);
    let resolveRecorded: (() => void) | undefined;
    const recordedPromise = new Promise<void>((resolve) => {
      resolveRecorded = resolve;
    });
    const mitigationsService = {
      backfillActiveBlockDeliveries: () => Promise.resolve(),
      getPendingDeliveriesForHost: () => Promise.resolve([]),
      recordDeliveryOutcome: () => {
        resolveRecorded?.();
        return Promise.resolve(null);
      },
    } as unknown as MitigationsService;
    const gateway = new RealtimeGatewayService(
      {} as NeonAuthGuard,
      apiKeyGuard,
      new HostsService(database),
      mitigationsService,
      realtimeBus,
    );
    gateway.attachToHttpServer(httpServer);

    const receivedBy: string[] = [];
    const connectAgent = async (label: string): Promise<ClientSocket> => {
      const client = createClient(agentUrl, {
        transports: ["websocket"],
        reconnection: false,
        auth: { apiKey: "cl_live_valid", hostname: "Prod-Edge-01", hostKey: "Prod-Edge-01" },
      });
      client.on(
        "mitigate",
        (_command: AgentMitigateCommand, ack: (res: { status: "applied" }) => void) => {
          receivedBy.push(label);
          ack({ status: "applied" });
        },
      );
      await waitForConnect(client);
      return client;
    };

    // The agent reconnected; the server has not yet noticed the old socket is dead.
    const oldSocket = await connectAgent("old");
    const newSocket = await connectAgent("new");

    try {
      await realtimeBus.publish({
        type: "mitigation:created",
        organizationId: ORG_ID,
        mitigation: makeMitigation(MITIGATION_LIVE_ID, "203.0.113.45"),
        deliveries: [makeDelivery(DELIVERY_LIVE_ID, MITIGATION_LIVE_ID)],
      });
      await recordedPromise;

      expect(receivedBy).toEqual(["new"]);
    } finally {
      oldSocket.disconnect();
      newSocket.disconnect();
      await gateway.onModuleDestroy();
      await realtimeBus.onModuleDestroy();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });
});
