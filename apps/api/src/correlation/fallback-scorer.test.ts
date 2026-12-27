import { describe, expect, it } from "bun:test";

import {
  COMPROMISE_AUTH_FAILURE_THRESHOLD,
  COMPROMISE_MIN_RISK_SCORE,
  scoreProfileHeuristic,
} from "./fallback-scorer.js";
import { EMPTY_BEHAVIOR } from "./ip-profile-window.js";
import type { IpProfile, IpProfileCounters } from "./ip-profile.types.js";

function makeProfile(
  counters: Partial<IpProfileCounters>,
  overrides: Partial<IpProfile> = {},
): IpProfile {
  return {
    organizationId: "22222222-2222-4222-8222-222222222222",
    ip: "203.0.113.45",
    firstSeenAt: "2026-12-03T18:00:00.000Z",
    lastSeenAt: "2026-12-03T18:10:00.000Z",
    totalEvents: 30,
    counters: {
      firewallBlocks: 0,
      httpResponses: 0,
      http4xx: 0,
      http5xx: 0,
      authFailures: 0,
      authSuccesses: 0,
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
    ...overrides,
  };
}

describe("scoreProfileHeuristic: login after repeated failures", () => {
  it("scores the lab scenario (23 SSH failures, then Accepted password, then web probing) as critical", () => {
    const assessment = scoreProfileHeuristic(
      makeProfile(
        { authFailures: 23, authSuccesses: 1, http4xx: 3 },
        { layersTouched: ["nginx", "linux_auth"], targetedPaths: ["/index.php?id=1"] },
      ),
    );

    expect(assessment.severity).toBe("critical");
    expect(assessment.riskScore).toBeGreaterThanOrEqual(COMPROMISE_MIN_RISK_SCORE);
    expect(assessment.mitreTechniques).toContain("T1078");
    expect(assessment.title).toContain("Likely account compromise");
    expect(assessment.aiStoryline).toContain("likely compromised account");
    expect(assessment.remediationSteps.join("\n")).toContain("testuser");
  });

  it(`escalates at exactly ${COMPROMISE_AUTH_FAILURE_THRESHOLD} failures and not below`, () => {
    const atThreshold = scoreProfileHeuristic(
      makeProfile({
        authFailures: COMPROMISE_AUTH_FAILURE_THRESHOLD,
        authSuccesses: 1,
      }),
    );
    expect(atThreshold.severity).toBe("critical");

    const belowThreshold = scoreProfileHeuristic(
      makeProfile({
        authFailures: COMPROMISE_AUTH_FAILURE_THRESHOLD - 1,
        authSuccesses: 1,
      }),
    );
    expect(belowThreshold.severity).not.toBe("critical");
    expect(belowThreshold.mitreTechniques).not.toContain("T1078");
  });

  it("does not escalate repeated failures without a successful login", () => {
    const assessment = scoreProfileHeuristic(makeProfile({ authFailures: 23 }));
    expect(assessment.severity).not.toBe("critical");
    expect(assessment.mitreTechniques).not.toContain("T1078");
  });
});
