import { describe, expect, it } from "bun:test";

import { AiTriageService, validateAiServiceUrl } from "./ai-triage.service.js";
import { INCIDENT_CREATION_THRESHOLD, scoreProfileHeuristic } from "./fallback-scorer.js";
import { EMPTY_BEHAVIOR } from "./ip-profile-window.js";
import type { IpProfile } from "./ip-profile.types.js";
import { buildFeatureRow } from "./profile-features.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";

function makeProfile(overrides: Partial<IpProfile> = {}): IpProfile {
  return {
    organizationId: ORG_ID,
    ip: "203.0.113.45",
    firstSeenAt: "2026-12-03T18:08:00.000Z",
    lastSeenAt: "2026-12-03T18:10:00.000Z",
    totalEvents: 1,
    counters: {
      firewallBlocks: 0,
      httpResponses: 0,
      http4xx: 0,
      http5xx: 0,
      authFailures: 0,
      authSuccesses: 0,
      appErrors: 0,
      sensitiveProbes: 0,
    },
    behavior: EMPTY_BEHAVIOR,
    layersTouched: ["nginx"],
    targetedPorts: [],
    targetedPaths: [],
    targetedUsernames: [],
    targetedHosts: ["host-1"],
    timeline: [],
    ...overrides,
  };
}

describe("scoreProfileHeuristic", () => {
  it("keeps benign single-layer traffic below incident creation threshold", () => {
    const assessment = scoreProfileHeuristic(
      makeProfile({
        totalEvents: 2,
        counters: {
          firewallBlocks: 0,
          httpResponses: 0,
          http4xx: 1,
          http5xx: 0,
          authFailures: 0,
          authSuccesses: 0,
          appErrors: 0,
          sensitiveProbes: 0,
        },
        targetedPaths: ["/api/status"],
      }),
    );

    expect(assessment.riskScore).toBeLessThan(INCIDENT_CREATION_THRESHOLD);
    expect(assessment.severity).toBe("low");
    expect(assessment.analysisSource).toBe("heuristic_fallback");
  });

  it("scores multi-layer recon, sensitive web probing, and SSH brute force as critical with MITRE TTPs", () => {
    const assessment = scoreProfileHeuristic(
      makeProfile({
        totalEvents: 22,
        counters: {
          firewallBlocks: 10,
          httpResponses: 0,
          http4xx: 6,
          http5xx: 0,
          authFailures: 6,
          authSuccesses: 0,
          appErrors: 0,
          sensitiveProbes: 0,
        },
        layersTouched: ["firewall", "nginx", "linux_auth"],
        targetedPorts: [22, 80, 443, 5432],
        targetedPaths: ["/.env", "/wp-login.php"],
        targetedUsernames: ["root", "admin"],
      }),
    );

    expect(assessment.riskScore).toBeGreaterThanOrEqual(85);
    expect(assessment.severity).toBe("critical");
    for (const tactic of ["TA0043", "TA0006", "TA0001"]) {
      expect(assessment.mitreTactics).toContain(tactic);
    }
    for (const technique of ["T1595", "T1110", "T1190"]) {
      expect(assessment.mitreTechniques).toContain(technique);
    }
    expect(assessment.remediationSteps.length).toBeGreaterThan(0);
    expect(assessment.aiStoryline).toContain("203.0.113.45");
  });
});

describe.serial("AiTriageService", () => {
  it("validates AI_SERVICE_URL eagerly", () => {
    expect(validateAiServiceUrl("https://ai.internal.cyberledger.dev/")).toBe(
      "https://ai.internal.cyberledger.dev",
    );
    expect(() => validateAiServiceUrl("ftp://ai.internal")).toThrow("protocol");
    expect(() => validateAiServiceUrl("not-a-url")).toThrow("Invalid AI_SERVICE_URL");
  });

  it("sends the rule score and features to /ai/v1/analyze and adds only the model's points", async () => {
    const prevUrl = process.env.AI_SERVICE_URL;
    const prevToken = process.env.AI_INTERNAL_TOKEN;
    const prevFetch = globalThis.fetch;

    let capturedUrl = "";
    let capturedAuth = "";
    let capturedBody: Record<string, unknown> = {};

    process.env.AI_SERVICE_URL = "http://ai.internal:8000/";
    process.env.AI_INTERNAL_TOKEN = "secret-ai-token";
    globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
      capturedUrl =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = init?.headers as Record<string, string> | undefined;
      capturedAuth = headers?.authorization ?? "";
      const rawBody = typeof init?.body === "string" ? init.body : "{}";
      capturedBody = JSON.parse(rawBody) as Record<string, unknown>;

      return Promise.resolve(
        new Response(
          JSON.stringify({
            // What an AI service from before the rules moved still sends.
            risk_score: 3,
            severity: "low",
            title: "Coordinated SSH brute force and .env probing",
            mitre_tactics: ["TA0006", "TA0001"],
            mitre_techniques: ["T1110", "T1190"],
            ai_storyline: "Stage-2 LLM storyline from FastAPI.",
            remediation_steps: ["Block IP immediately"],
            analysis_source: "ai_stage2",
            model: { score: 0.97, threshold: 0.95, threshold_high: 0.99 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    }) as unknown as typeof fetch;

    try {
      const service = new AiTriageService();
      expect(service.isConfigured()).toBe(true);

      const profile = makeProfile({ targetedPaths: ["/api/export?file=a%3Bwhoami"] });
      const rules = scoreProfileHeuristic(profile);
      const assessment = await service.analyzeIp(ORG_ID, "203.0.113.45", profile, []);

      expect(capturedUrl).toBe("http://ai.internal:8000/ai/v1/analyze");
      expect(capturedAuth).toBe("Bearer secret-ai-token");
      expect(capturedBody.organization_id).toBe(ORG_ID);
      expect(capturedBody.attacker_ip).toBe("203.0.113.45");
      expect(rules.riskScore).toBe(42);
      expect(capturedBody.rules).toEqual({
        risk_score: 42,
        severity: "medium",
        title: "Remote command injection attempt from 203.0.113.45",
        signals: ["rce", "command_injection", "web_exploit"],
        findings: ["attempted remote command injection"],
        mitre_techniques: ["T1190"],
      });
      expect(capturedBody.features).toEqual(buildFeatureRow(profile));
      expect(assessment).toEqual({
        riskScore: 57,
        severity: "medium",
        ruleScore: 42,
        modelScore: 0.97,
        modelFlagged: true,
        narrativeRequested: true,
        title: "Coordinated SSH brute force and .env probing",
        mitreTactics: ["TA0006", "TA0001"],
        mitreTechniques: ["T1110", "T1190"],
        aiStoryline: "Stage-2 LLM storyline from FastAPI.",
        remediationSteps: ["Block IP immediately"],
        analysisSource: "ai_stage2",
      });
    } finally {
      globalThis.fetch = prevFetch;
      if (prevUrl === undefined) {
        delete process.env.AI_SERVICE_URL;
      } else {
        process.env.AI_SERVICE_URL = prevUrl;
      }
      if (prevToken === undefined) {
        delete process.env.AI_INTERNAL_TOKEN;
      } else {
        process.env.AI_INTERNAL_TOKEN = prevToken;
      }
    }
  });

  it("keeps a busy visitor from opening an incident when the model is sure, unless auto-block acts on it", async () => {
    const prevUrl = process.env.AI_SERVICE_URL;
    const prevFetch = globalThis.fetch;
    process.env.AI_SERVICE_URL = "http://ai.internal:8000";
    let thresholdLow: number | undefined = 0.2;
    globalThis.fetch = (() =>
      Promise.resolve(
        Response.json({
          title: "Busy visitor",
          model: { score: 0.01, threshold_low: thresholdLow, threshold: 0.9, threshold_high: 0.98 },
        }),
      )) as unknown as typeof fetch;

    try {
      const service = new AiTriageService();
      const base = makeProfile();
      const visitor = makeProfile({
        totalEvents: 300,
        counters: { ...base.counters, httpResponses: 300, http4xx: 25, sensitiveProbes: 0 },
        layersTouched: ["nginx", "linux_auth"],
        targetedPaths: ["/", "/about.php"],
        targetedPorts: [80],
        targetedUsernames: [],
        timeline: [],
      });
      const { riskScore: ruleScore } = scoreProfileHeuristic(visitor);
      expect(ruleScore).toBeGreaterThanOrEqual(INCIDENT_CREATION_THRESHOLD);
      const riskWith = async (autoBlockFrom: number | null) =>
        (await service.analyzeIp(ORG_ID, "203.0.113.45", visitor, [], autoBlockFrom)).riskScore;

      expect(await riskWith(null)).toBeLessThan(INCIDENT_CREATION_THRESHOLD);
      expect(await riskWith(90)).toBeLessThan(INCIDENT_CREATION_THRESHOLD);
      expect(await riskWith(ruleScore)).toBe(ruleScore);
      thresholdLow = undefined; // an AI service from before this field
      expect(await riskWith(null)).toBe(ruleScore);
    } finally {
      globalThis.fetch = prevFetch;
      if (prevUrl === undefined) {
        delete process.env.AI_SERVICE_URL;
      } else {
        process.env.AI_SERVICE_URL = prevUrl;
      }
    }
  });

  it("keeps the same rule score when the AI service returns 503, bad data, or nothing", async () => {
    const prevUrl = process.env.AI_SERVICE_URL;
    const prevFetch = globalThis.fetch;

    process.env.AI_SERVICE_URL = "http://ai.internal:8000";

    const attackProfile = makeProfile({
      totalEvents: 12,
      counters: {
        firewallBlocks: 0,
        httpResponses: 0,
        http4xx: 0,
        http5xx: 0,
        authFailures: 6,
        authSuccesses: 0,
        appErrors: 0,
        sensitiveProbes: 0,
      },
      layersTouched: ["linux_auth"],
      targetedUsernames: ["root", "admin"],
    });

    try {
      const service = new AiTriageService();
      const { riskScore } = scoreProfileHeuristic(attackProfile);
      expect(riskScore).toBeGreaterThanOrEqual(INCIDENT_CREATION_THRESHOLD);

      globalThis.fetch = (() =>
        Promise.resolve(
          new Response("Service unavailable", { status: 503 }),
        )) as unknown as typeof fetch;
      const from503 = await service.analyzeIp(ORG_ID, "203.0.113.45", attackProfile, []);
      expect(from503.analysisSource).toBe("heuristic_fallback");
      expect(from503.riskScore).toBe(riskScore);

      globalThis.fetch = (() =>
        Promise.resolve(
          new Response(JSON.stringify({ risk_score: "not-a-number" }), {
            status: 200,
          }),
        )) as unknown as typeof fetch;
      const fromInvalid = await service.analyzeIp(ORG_ID, "203.0.113.45", attackProfile, []);
      expect(fromInvalid).toEqual(from503);

      globalThis.fetch = (() =>
        Promise.reject(new Error("network timeout"))) as unknown as typeof fetch;
      const fromTimeout = await service.analyzeIp(ORG_ID, "203.0.113.45", attackProfile, []);
      expect(fromTimeout).toEqual(from503);

      globalThis.fetch = (() =>
        Promise.resolve(
          new Response(
            // Also what a service without a usable model answers.
            JSON.stringify({
              title: "RAG-only narrative",
              analysis_source: "ai_stage2_rag",
              model: null,
            }),
            { status: 200 },
          ),
        )) as unknown as typeof fetch;
      const fromRagOnly = await service.analyzeIp(ORG_ID, "203.0.113.45", attackProfile, []);
      expect(fromRagOnly.analysisSource).toBe("ai_stage2_rag");
      expect(fromRagOnly.riskScore).toBe(riskScore);
      expect(fromRagOnly.modelScore).toBeNull();
    } finally {
      globalThis.fetch = prevFetch;
      if (prevUrl === undefined) {
        delete process.env.AI_SERVICE_URL;
      } else {
        process.env.AI_SERVICE_URL = prevUrl;
      }
    }
  });
});
