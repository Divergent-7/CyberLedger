import { describe, expect, it } from "bun:test";

import { normalizeEvent } from "../ingest/normalizer/parsers.js";
import { COMPROMISE_MIN_RISK_SCORE, scoreProfileHeuristic } from "./fallback-scorer.js";
import { EMPTY_BEHAVIOR, isAuthFailure, isAuthSuccess } from "./ip-profile-window.js";
import type { IpProfile } from "./ip-profile.types.js";

const FALLBACK_TS = new Date("2026-12-07T14:00:00.000Z");
const ADMIN_IP = "192.168.56.1";

function parse(message: string) {
  return normalizeEvent(
    { sourceLayer: "linux_auth", serviceName: null, timestamp: null, message, rawData: null },
    FALLBACK_TS,
  );
}

function countAuth(lines: readonly string[]) {
  const events = lines.map(parse);
  return {
    authFailures: events.filter(isAuthFailure).length,
    authSuccesses: events.filter(isAuthSuccess).length,
  };
}

function profileFor(counters: { authFailures: number; authSuccesses: number }): IpProfile {
  return {
    organizationId: "22222222-2222-4222-8222-222222222222",
    ip: ADMIN_IP,
    firstSeenAt: "2026-12-07T14:00:00.000Z",
    lastSeenAt: "2026-12-07T14:55:00.000Z",
    totalEvents: 20,
    counters: {
      firewallBlocks: 0,
      httpResponses: 0,
      http4xx: 0,
      http5xx: 0,
      appErrors: 0,
      sensitiveProbes: 0,
      ...counters,
    },
    behavior: EMPTY_BEHAVIOR,
    layersTouched: ["linux_auth"],
    targetedPorts: [22],
    targetedPaths: [],
    targetedUsernames: ["testuser"],
    targetedHosts: ["host-1"],
    timeline: [],
  };
}

function normalSession(minute: number, port: number): string[] {
  const ts = `Dec  7 14:${String(minute).padStart(2, "0")}`;
  return [
    `${ts}:01 victim sshd[${port}]: Accepted password for testuser from ${ADMIN_IP} port ${port} ssh2`,
    `${ts}:01 victim sshd[${port}]: pam_unix(sshd:session): session opened for user testuser(uid=1000) by (uid=0)`,
    `${ts}:40 victim sshd[${port}]: Received disconnect from ${ADMIN_IP} port ${port}:11: disconnected by user`,
    `${ts}:40 victim sshd[${port}]: Disconnected from user testuser ${ADMIN_IP} port ${port}`,
    `${ts}:40 victim sshd[${port}]: pam_unix(sshd:session): session closed for user testuser`,
  ];
}

function mistypedPassword(minute: number, port: number, ip = ADMIN_IP): string[] {
  const ts = `Dec  7 14:${String(minute).padStart(2, "0")}`;
  return [
    `${ts}:01 victim sshd[${port}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=${ip}  user=testuser`,
    `${ts}:03 victim sshd[${port}]: Failed password for testuser from ${ip} port ${port} ssh2`,
    `${ts}:05 victim sshd[${port}]: Connection closed by authenticating user testuser ${ip} port ${port} [preauth]`,
  ];
}

describe("SSH auth failure counting", () => {
  it("parses a normal session disconnect as a non-failure and a preauth close as a failure", () => {
    const normal = parse(
      `Dec  7 14:00:40 victim sshd[51234]: Disconnected from user testuser ${ADMIN_IP} port 51234`,
    );
    expect(normal.action).toBe("ssh_disconnect");
    expect(normal.outcome).toBe("unknown");

    const preauth = parse(
      `Dec  7 14:00:40 victim sshd[51234]: Disconnected from invalid user admin ${ADMIN_IP} port 51234 [preauth]`,
    );
    expect(preauth.action).toBe("ssh_disconnect");
    expect(preauth.outcome).toBe("failure");
  });

  // Lines from the lab's brute-force and port-scan runs that name only the address.
  const ADDRESS_ONLY_LINES = [
    ["Connection closed by 192.168.56.101 port 48861", "ssh_disconnect", "unknown"],
    ["Connection closed by 192.168.56.101 port 48861 [preauth]", "ssh_disconnect", "failure"],
    ["Connection reset by 192.168.56.101 port 48861", "ssh_disconnect", "unknown"],
    [
      "Received disconnect from 192.168.56.101 port 48861:11: Bye Bye [preauth]",
      "ssh_disconnect",
      "failure",
    ],
    [
      "Received disconnect from 192.168.56.101 port 48861:11: disconnected by user",
      "ssh_disconnect",
      "unknown",
    ],
    [
      "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.56.101  user=testuser",
      "pam_auth",
      "failure",
    ],
  ] as const;

  it.each(ADDRESS_ONLY_LINES)("keeps the source address of %p", (body, action, outcome) => {
    const event = parse(`Dec  7 14:00:40 victim sshd[51234]: ${body}`);
    expect(event.srcIp).toBe("192.168.56.101");
    expect(event.action).toBe(action);
    expect(event.outcome).toBe(outcome);
  });

  it("counts none of the address-only lines as failures or successes", () => {
    const lines = ADDRESS_ONLY_LINES.map(([body]) => `Dec  7 14:00:40 victim sshd[51234]: ${body}`);
    expect(countAuth(lines)).toEqual({ authFailures: 0, authSuccesses: 0 });
  });

  it("counts a normal session as 1 success and 0 failures", () => {
    expect(countAuth(normalSession(0, 51234))).toEqual({ authFailures: 0, authSuccesses: 1 });
  });

  it("counts one mistyped password followed by a correct one as exactly 1 failure and 1 success", () => {
    expect(countAuth([...mistypedPassword(0, 51234), ...normalSession(1, 51240)])).toEqual({
      authFailures: 1,
      authSuccesses: 1,
    });
  });

  it("counts a hydra-style burst of N Failed password lines (+ PAM + preauth) as N failures", () => {
    const attacker = "203.0.113.45";
    const n = 23;
    const lines = Array.from({ length: n }, (_, i) =>
      mistypedPassword(i % 60, 40_000 + i, attacker),
    ).flat();
    expect(countAuth(lines)).toEqual({ authFailures: n, authSuccesses: 0 });
  });

  it("keeps non-sshd PAM failures (su) counted once", () => {
    expect(
      countAuth([
        "Dec  7 14:00:01 victim su: pam_unix(su:auth): authentication failure; logname=testuser uid=1000 euid=0 tty=/dev/pts/0 ruser=testuser rhost=192.168.56.1  user=root",
        "Dec  7 14:00:03 victim su: FAILED SU (to root) testuser on pts/0",
      ]),
    ).toEqual({ authFailures: 1, authSuccesses: 0 });
  });

  it("does not flag 5 normal logins in an hour as an account compromise", () => {
    const lines = [0, 12, 24, 36, 48].flatMap((minute, i) => normalSession(minute, 51_000 + i));
    const counters = countAuth(lines);
    expect(counters).toEqual({ authFailures: 0, authSuccesses: 5 });

    const assessment = scoreProfileHeuristic(profileFor(counters));
    expect(assessment.severity).not.toBe("critical");
    expect(assessment.riskScore).toBeLessThan(COMPROMISE_MIN_RISK_SCORE);
    expect(assessment.mitreTechniques).not.toContain("T1078");
  });

  it("still scores a brute force followed by a successful login as critical", () => {
    const attacker = "203.0.113.45";
    const lines = [
      ...Array.from({ length: 23 }, (_, i) => mistypedPassword(i, 40_000 + i, attacker)).flat(),
      `Dec  7 14:30:01 victim sshd[41000]: Accepted password for testuser from ${attacker} port 41000 ssh2`,
    ];
    const counters = countAuth(lines);
    expect(counters).toEqual({ authFailures: 23, authSuccesses: 1 });

    const assessment = scoreProfileHeuristic({ ...profileFor(counters), ip: attacker });
    expect(assessment.severity).toBe("critical");
    expect(assessment.riskScore).toBeGreaterThanOrEqual(COMPROMISE_MIN_RISK_SCORE);
  });
});
