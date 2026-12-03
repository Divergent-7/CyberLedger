import { describe, expect, it } from "bun:test";

import { normalizeEvent } from "./parsers.js";

const FALLBACK_TS = new Date("2026-12-03T18:10:00.000Z");

describe("4-layer log normalizer", () => {
  it("parses UFW firewall BLOCK and ALLOW lines", () => {
    const blocked = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: "2026-12-03T18:09:55.000Z",
        message:
          "Dec  3 18:09:55 prod-edge-01 kernel: [12345.67] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.45 DST=10.0.1.12 LEN=60 PROTO=TCP SPT=54321 DPT=22 SYN",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(blocked.sourceLayer).toBe("firewall");
    expect(blocked.serviceName).toBe("ufw");
    expect(blocked.srcIp).toBe("203.0.113.45");
    expect(blocked.dstIp).toBe("10.0.1.12");
    expect(blocked.srcPort).toBe(54321);
    expect(blocked.dstPort).toBe(22);
    expect(blocked.action).toBe("block");
    expect(blocked.outcome).toBe("denied");
    expect(blocked.severityInitial).toBe("medium");
    expect(blocked.timestamp.toISOString()).toBe("2026-12-03T18:09:55.000Z");

    const allowed = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: null,
        message: "[UFW ALLOW] IN=eth0 SRC=2001:db8::42 DST=2001:db8::1 PROTO=TCP SPT=44444 DPT=443",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(allowed.srcIp).toBe("2001:db8::42");
    expect(allowed.dstIp).toBe("2001:db8::1");
    expect(allowed.action).toBe("allow");
    expect(allowed.outcome).toBe("allowed");
    expect(allowed.severityInitial).toBe("info");
  });

  it("parses Nginx combined access logs, JSON access logs, and error logs", () => {
    const combined = normalizeEvent(
      {
        sourceLayer: "nginx",
        serviceName: null,
        timestamp: null,
        message:
          '203.0.113.45 - alice [03/Dec/2026:18:10:05 +0000] "POST /api/login?next=/admin HTTP/1.1" 401 128 "-" "curl/8.5.0"',
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(combined.serviceName).toBe("nginx");
    expect(combined.srcIp).toBe("203.0.113.45");
    expect(combined.username).toBe("alice");
    expect(combined.httpMethod).toBe("POST");
    expect(combined.endpoint).toBe("/api/login?next=/admin");
    expect(combined.statusCode).toBe(401);
    expect(combined.action).toBe("http_request");
    expect(combined.outcome).toBe("failure");
    expect(combined.severityInitial).toBe("medium");
    expect(combined.timestamp.toISOString()).toBe("2026-12-03T18:10:05.000Z");

    const jsonAccess = normalizeEvent(
      {
        sourceLayer: "nginx",
        serviceName: null,
        timestamp: null,
        message: JSON.stringify({
          time_iso8601: "2026-12-03T18:11:00+00:00",
          remote_addr: "198.51.100.7",
          remote_user: "-",
          request_method: "GET",
          request_uri: "/v1/orders",
          status: 502,
        }),
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(jsonAccess.srcIp).toBe("198.51.100.7");
    expect(jsonAccess.username).toBeNull();
    expect(jsonAccess.httpMethod).toBe("GET");
    expect(jsonAccess.endpoint).toBe("/v1/orders");
    expect(jsonAccess.statusCode).toBe(502);
    expect(jsonAccess.outcome).toBe("failure");
    expect(jsonAccess.severityInitial).toBe("high");

    const errorLog = normalizeEvent(
      {
        sourceLayer: "nginx",
        serviceName: null,
        timestamp: null,
        message:
          '2026/12/03 18:12:00 [error] 1234#1234: *56 open() "/var/www/.env" failed, client: 203.0.113.99, server: app.example.com, request: "GET /.env HTTP/1.1"',
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(errorLog.srcIp).toBe("203.0.113.99");
    expect(errorLog.httpMethod).toBe("GET");
    expect(errorLog.endpoint).toBe("/.env");
    expect(errorLog.action).toBe("nginx_error");
    expect(errorLog.outcome).toBe("failure");
    expect(errorLog.severityInitial).toBe("high");
    expect(errorLog.timestamp.toISOString()).toBe("2026-12-03T18:12:00.000Z");
  });

  it("parses Linux auth logs (SSH failed/accepted/invalid user, sudo, PAM)", () => {
    const failedSsh = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message:
          "Dec  3 18:10:01 prod-edge-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 55122 ssh2",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(failedSsh.serviceName).toBe("sshd");
    expect(failedSsh.username).toBe("admin");
    expect(failedSsh.srcIp).toBe("203.0.113.45");
    expect(failedSsh.srcPort).toBe(55122);
    expect(failedSsh.dstPort).toBe(22);
    expect(failedSsh.action).toBe("ssh_login");
    expect(failedSsh.outcome).toBe("failure");
    expect(failedSsh.severityInitial).toBe("high");

    const acceptedSsh = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message:
          "Dec  3 18:10:05 prod-edge-01 sshd[1234]: Accepted publickey for deploy from 198.51.100.10 port 49200 ssh2",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(acceptedSsh.username).toBe("deploy");
    expect(acceptedSsh.srcIp).toBe("198.51.100.10");
    expect(acceptedSsh.outcome).toBe("success");
    expect(acceptedSsh.severityInitial).toBe("info");

    const sudoExec = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message:
          "Dec  3 18:10:07 prod-edge-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(sudoExec.serviceName).toBe("sudo");
    expect(sudoExec.username).toBe("deploy");
    expect(sudoExec.action).toBe("sudo_exec");
    expect(sudoExec.outcome).toBe("success");
    expect(sudoExec.severityInitial).toBe("medium");
  });

  it("maps Pino custom_app JSON via Smart Field Mapper and honors org custom overrides", () => {
    const pinoLog = normalizeEvent(
      {
        sourceLayer: "custom_app",
        serviceName: null,
        timestamp: 1_796_321_401_000,
        message: "Rate limit exceeded",
        rawData: {
          level: 40,
          time: 1_796_321_401_000,
          service: "checkout-api",
          msg: "Rate limit exceeded",
          req: {
            method: "post",
            url: "/v1/payments/charge",
            headers: {
              "x-forwarded-for": "::ffff:203.0.113.77, 10.0.0.5",
            },
          },
          res: { statusCode: 429 },
          userId: "usr_9941",
        },
      },
      FALLBACK_TS,
    );

    expect(pinoLog.serviceName).toBe("checkout-api");
    expect(pinoLog.srcIp).toBe("203.0.113.77");
    expect(pinoLog.httpMethod).toBe("POST");
    expect(pinoLog.endpoint).toBe("/v1/payments/charge");
    expect(pinoLog.statusCode).toBe(429);
    expect(pinoLog.username).toBe("usr_9941");
    expect(pinoLog.outcome).toBe("failure");
    expect(pinoLog.severityInitial).toBe("medium");
    expect(pinoLog.timestamp.getTime()).toBe(1_796_321_401_000);

    const customMapped = normalizeEvent(
      {
        sourceLayer: "custom_app",
        serviceName: null,
        timestamp: null,
        message: "Custom event",
        rawData: {
          ip: "10.0.0.1",
          meta: { realClientIp: "198.51.100.88", actorHandle: "sec-ops" },
        },
      },
      FALLBACK_TS,
      {
        src_ip: ["meta.realClientIp"],
        username: ["meta.actorHandle"],
      },
    );

    expect(customMapped.srcIp).toBe("198.51.100.88");
    expect(customMapped.username).toBe("sec-ops");
  });

  it("coerces invalid IP addresses to null so Postgres inet inserts never fail", () => {
    const result = normalizeEvent(
      {
        sourceLayer: "custom_app",
        serviceName: null,
        timestamp: null,
        message: "Malformed client ip",
        rawData: {
          clientIp: "unknown-host-not-an-ip",
          dstIp: "999.999.999.999",
          srcPort: 99_999,
          statusCode: 999,
        },
      },
      FALLBACK_TS,
    );

    expect(result.srcIp).toBeNull();
    expect(result.dstIp).toBeNull();
    expect(result.srcPort).toBeNull();
    expect(result.statusCode).toBeNull();
  });
});
