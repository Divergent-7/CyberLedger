import { describe, expect, it } from "bun:test";

import Fastify from "fastify";

import { fastifyOptions } from "./fastify-options.js";

// Headers as Railway's edge delivers them (seen in cyberledger-api request logs): the socket
// peer is Railway's internal proxy, and X-Forwarded-For is "<client>, <edge>".
const RAILWAY_PROXY = "100.64.0.8";
const RAILWAY_EDGE = "79.127.178.81";

async function requestIp(forwardedFor: string): Promise<string> {
  const app = Fastify(fastifyOptions);
  app.get("/ip", (req) => ({ ip: req.ip }));
  const res = await app.inject({
    method: "GET",
    url: "/ip",
    remoteAddress: RAILWAY_PROXY,
    headers: { "x-forwarded-for": forwardedFor },
  });
  await app.close();
  return (res.json() as { ip: string }).ip;
}

describe("fastifyOptions behind Railway's edge", () => {
  it("gives each client its own req.ip, the key ThrottlerGuard counts by", async () => {
    expect(await requestIp(`203.0.113.10, ${RAILWAY_EDGE}`)).toBe("203.0.113.10");
    expect(await requestIp(`198.51.100.20, ${RAILWAY_EDGE}`)).toBe("198.51.100.20");
  });

  it("ignores X-Forwarded-For entries a client prepends", async () => {
    expect(await requestIp(`192.0.2.99, 203.0.113.10, ${RAILWAY_EDGE}`)).toBe("203.0.113.10");
  });
});
