import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { Server } from "socket.io";

import type * as SocketModule from "./socket";

const noop = () => {};

function jwt(expSecondsFromNow: number, sub = "user-1"): string {
  const payload = { sub, exp: Math.floor(Date.now() / 1000) + expSecondsFromNow };
  return `e30.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;
}

const VALID = jwt(3600);
const EXPIRED = jwt(-60);

function handlersWith(
  overrides: Partial<SocketModule.DashboardSocketHandlers>,
): SocketModule.DashboardSocketHandlers {
  return {
    onStatusChange: noop,
    onTokenExpired: noop,
    onIncidentUpserted: noop,
    onMitigationCreated: noop,
    onMitigationDeliveryUpdated: noop,
    onHostStatus: noop,
    onLogsIngested: noop,
    ...overrides,
  };
}

describe("connectDashboardSocket", () => {
  let io: Server;
  let connectDashboardSocket: typeof SocketModule.connectDashboardSocket;
  const rejectedTokens = new Set<string>([EXPIRED]);

  beforeAll(async () => {
    const httpServer = createServer();
    io = new Server(httpServer);
    io.of("/dashboard").use((socket, next) => {
      const { token } = socket.handshake.auth as { token?: string };
      next(token && !rejectedTokens.has(token) ? undefined : new Error("Unauthorized"));
    });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const { port } = httpServer.address() as AddressInfo;
    process.env.VITE_API_URL = `http://127.0.0.1:${port}`;
    ({ connectDashboardSocket } = await import("./socket"));
  });

  afterAll(async () => {
    await io.close();
  });

  it("asks for a fresh token when the server rejects an expired one", async () => {
    const expired = Promise.withResolvers<void>();
    const disconnect = connectDashboardSocket(
      EXPIRED,
      "org-1",
      handlersWith({ onTokenExpired: () => expired.resolve() }),
    );

    await expired.promise;
    disconnect();
  });

  it("does not ask for a fresh token when an unexpired token is rejected", async () => {
    const token = jwt(3600, "revoked-user");
    rejectedTokens.add(token);
    const rejected = Promise.withResolvers<void>();
    let refreshes = 0;
    const disconnect = connectDashboardSocket(
      token,
      "org-1",
      handlersWith({
        onStatusChange: (status) => {
          if (status === "disconnected") rejected.resolve();
        },
        onTokenExpired: () => {
          refreshes += 1;
        },
      }),
    );

    await rejected.promise;
    disconnect();
    expect(refreshes).toBe(0);
  });

  it("connects with a valid token", async () => {
    const connected = Promise.withResolvers<void>();
    const disconnect = connectDashboardSocket(
      VALID,
      "org-1",
      handlersWith({
        onStatusChange: (status) => {
          if (status === "connected") connected.resolve();
        },
      }),
    );

    await connected.promise;
    disconnect();
  });
});
