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

  it("parses Windows Defender Firewall pfirewall.log and WFP EventID 5152/5157 records", () => {
    const dropped = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: null,
        message:
          "2026-12-04 01:15:22 DROP TCP 203.0.113.45 192.168.1.10 54321 3389 52 S 123456 0 64240 - - - RECEIVE",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(dropped.serviceName).toBe("windows_firewall");
    expect(dropped.srcIp).toBe("203.0.113.45");
    expect(dropped.dstIp).toBe("192.168.1.10");
    expect(dropped.srcPort).toBe(54321);
    expect(dropped.dstPort).toBe(3389);
    expect(dropped.action).toBe("block");
    expect(dropped.outcome).toBe("denied");
    expect(dropped.severityInitial).toBe("medium");
    expect(dropped.timestamp.toISOString()).toBe("2026-12-04T01:15:22.000Z");

    const allowed = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: null,
        message:
          "2026-12-04 01:15:25 ALLOW ICMP 198.51.100.12 192.168.1.10 - - 64 - - - - 8 0 - RECEIVE",
        rawData: null,
      },
      FALLBACK_TS,
    );

    expect(allowed.action).toBe("allow");
    expect(allowed.outcome).toBe("allowed");
    expect(allowed.srcPort).toBeNull();
    expect(allowed.dstPort).toBeNull();

    const wfpBlocked = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: "2026-12-04T01:16:00.000Z",
        message: null,
        rawData: {
          EventID: 5152,
          Channel: "Security",
          StringInserts: [
            "4",
            "System",
            "%%14592",
            "203.0.113.88",
            "49876",
            "10.0.0.5",
            "445",
            "6",
          ],
        },
      },
      FALLBACK_TS,
    );

    expect(wfpBlocked.serviceName).toBe("windows_wfp");
    expect(wfpBlocked.srcIp).toBe("203.0.113.88");
    expect(wfpBlocked.srcPort).toBe(49876);
    expect(wfpBlocked.dstIp).toBe("10.0.0.5");
    expect(wfpBlocked.dstPort).toBe(445);
    expect(wfpBlocked.action).toBe("block");
    expect(wfpBlocked.outcome).toBe("denied");
    expect(wfpBlocked.rawMessage).toContain("EventID=5152");
  });

  it("parses Windows Security Event Log auth records (4625 failed RDP logon, 4624 success, 4740 lockout)", () => {
    const failedInserts = Array.from({ length: 21 }, () => "-");
    failedInserts[5] = "Administrator";
    failedInserts[10] = "10";
    failedInserts[19] = "203.0.113.77";
    failedInserts[20] = "51999";

    const failedLogon = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: "2026-12-04T01:17:00.000Z",
        message: null,
        rawData: {
          EventID: 4625,
          Channel: "Security",
          ProviderName: "Microsoft-Windows-Security-Auditing",
          StringInserts: failedInserts,
        },
      },
      FALLBACK_TS,
    );

    expect(failedLogon.serviceName).toBe("windows_security");
    expect(failedLogon.username).toBe("Administrator");
    expect(failedLogon.srcIp).toBe("203.0.113.77");
    expect(failedLogon.srcPort).toBe(51999);
    expect(failedLogon.dstPort).toBe(3389);
    expect(failedLogon.action).toBe("win_logon");
    expect(failedLogon.outcome).toBe("failure");
    expect(failedLogon.severityInitial).toBe("high");
    expect(failedLogon.rawMessage).toContain("4625");

    const okInserts = Array.from({ length: 20 }, () => "-");
    okInserts[5] = "alice";
    okInserts[8] = "3";
    okInserts[18] = "198.51.100.14";
    okInserts[19] = "50012";

    const okLogon = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message: null,
        rawData: {
          EventID: 4624,
          StringInserts: okInserts,
        },
      },
      FALLBACK_TS,
    );

    expect(okLogon.username).toBe("alice");
    expect(okLogon.srcIp).toBe("198.51.100.14");
    expect(okLogon.dstPort).toBe(445);
    expect(okLogon.outcome).toBe("success");
    expect(okLogon.severityInitial).toBe("info");

    const lockout = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message: null,
        rawData: {
          EventID: 4740,
          StringInserts: ["bob", "WORKSTATION-1"],
        },
      },
      FALLBACK_TS,
    );

    expect(lockout.username).toBe("bob");
    expect(lockout.action).toBe("win_account_lockout");
    expect(lockout.outcome).toBe("failure");
    expect(lockout.severityInitial).toBe("high");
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

  it("keeps the client of nginx access lines whose request is not plain HTTP", () => {
    // What nginx logs for nmap's service probes and for an unencoded injection payload.
    const access = (request: string) =>
      normalizeEvent(
        {
          sourceLayer: "nginx",
          serviceName: null,
          timestamp: null,
          message: `192.168.56.101 - - [26/Dec/2026:10:00:00 +0000] "${request}" 400 157 "-" "-"`,
          rawData: null,
        },
        FALLBACK_TS,
      );

    for (const [request, httpMethod, endpoint] of [
      ["\\x16\\x03\\x01\\x00S\\x01\\x00\\x00O", null, null],
      ["", null, null],
      ["OPTIONS / RTSP/1.0", "OPTIONS", "/"],
      ["GET /item?id=1 OR 1=1 HTTP/1.1", "GET", "/item?id=1 OR 1=1"],
    ] as const) {
      expect(access(request)).toMatchObject({
        srcIp: "192.168.56.101",
        statusCode: 400,
        action: "http_request",
        httpMethod,
        endpoint,
        timestamp: new Date("2026-12-26T10:00:00.000Z"),
      });
    }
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

  it("marks sudo attempts that sudo itself rejected as failures", () => {
    const sudo = (reason: string) =>
      normalizeEvent(
        {
          sourceLayer: "linux_auth",
          serviceName: null,
          timestamp: null,
          message: `Dec  3 18:10:09 prod-edge-01 sudo:   intern : ${reason} ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/bin/bash`,
          rawData: null,
        },
        FALLBACK_TS,
      );

    for (const reason of [
      "3 incorrect password attempts",
      "1 incorrect password attempt",
      "user NOT in sudoers",
      "command not allowed",
    ]) {
      const denied = sudo(reason);
      expect(denied.username).toBe("intern");
      expect(denied.action).toBe("sudo_exec");
      expect(denied.outcome).toBe("failure");
    }

    const noTty = normalizeEvent(
      {
        sourceLayer: "linux_auth",
        serviceName: null,
        timestamp: null,
        message:
          "Dec  3 18:10:10 prod-edge-01 sudo:   deploy : PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl restart app",
        rawData: null,
      },
      FALLBACK_TS,
    );
    expect(noTty.outcome).toBe("success");
  });

  it("parses syslog lines with BSD and RFC 3339 timestamp prefixes", () => {
    const auth = (message: string) =>
      normalizeEvent(
        { sourceLayer: "linux_auth", serviceName: null, timestamp: null, message, rawData: null },
        FALLBACK_TS,
      );

    const bsdSudo = auth(
      "Dec  7 14:02:11 victim sudo: testuser : TTY=pts/0 ; PWD=/home/testuser ; USER=root ; COMMAND=/bin/ls",
    );
    expect(bsdSudo.serviceName).toBe("sudo");
    expect(bsdSudo.username).toBe("testuser");
    expect(bsdSudo.action).toBe("sudo_exec");

    const isoSudo = auth(
      "2026-12-07T14:02:11.886953+02:00 victim sudo: testuser : TTY=pts/0 ; PWD=/home/testuser ; USER=root ; COMMAND=/bin/ls",
    );
    expect(isoSudo.serviceName).toBe("sudo");
    expect(isoSudo.username).toBe("testuser");
    expect(isoSudo.action).toBe("sudo_exec");
    expect(isoSudo.severityInitial).toBe("medium");

    const isoSshFailed = auth(
      "2026-12-07T14:03:00.123456-05:00 victim sshd[4321]: Failed password for root from 203.0.113.45 port 55122 ssh2",
    );
    expect(isoSshFailed.serviceName).toBe("sshd");
    expect(isoSshFailed.username).toBe("root");
    expect(isoSshFailed.srcIp).toBe("203.0.113.45");
    expect(isoSshFailed.srcPort).toBe(55122);
    expect(isoSshFailed.action).toBe("ssh_login");
    expect(isoSshFailed.outcome).toBe("failure");

    const isoZulu = auth(
      "2026-12-07T12:03:05Z victim sshd[4321]: Accepted publickey for deploy from 198.51.100.10 port 49200 ssh2",
    );
    expect(isoZulu.serviceName).toBe("sshd");
    expect(isoZulu.username).toBe("deploy");
    expect(isoZulu.outcome).toBe("success");

    const isoUfw = normalizeEvent(
      {
        sourceLayer: "firewall",
        serviceName: null,
        timestamp: null,
        message:
          "2026-12-07T14:04:00.000001+02:00 victim kernel: [12345.67] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.45 DST=10.0.1.12 LEN=60 PROTO=TCP SPT=54321 DPT=22 SYN",
        rawData: null,
      },
      FALLBACK_TS,
    );
    expect(isoUfw.serviceName).toBe("ufw");
    expect(isoUfw.srcIp).toBe("203.0.113.45");
    expect(isoUfw.dstPort).toBe(22);
    expect(isoUfw.action).toBe("block");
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
