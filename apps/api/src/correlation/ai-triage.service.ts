import { IncidentAnalysisSourceSchema } from "@cyberledger/contracts";
import { Injectable, Logger } from "@nestjs/common";
import { z } from "zod";

import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import { scoreProfileHeuristic, type ThreatAssessment } from "./fallback-scorer.js";
import type { IpProfile } from "./ip-profile.types.js";

const DEFAULT_AI_TIMEOUT_MS = 5_000;
const MAX_EVENTS_FOR_AI = 50;

/** The explanation only. A score or severity in the response is ignored: the rules own both. */
const AiAnalyzeResponseSchema = z.object({
  title: z.string().trim().min(1).max(240),
  mitre_tactics: z.array(z.string().trim().min(1).max(64)).max(20).default([]),
  mitre_techniques: z.array(z.string().trim().min(1).max(64)).max(30).default([]),
  ai_storyline: z.string().trim().max(8_000).nullable().optional(),
  remediation_steps: z.array(z.string().trim().min(1).max(500)).max(20).default([]),
  analysis_source: IncidentAnalysisSourceSchema.default("ai_stage1"),
});

export function validateAiServiceUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid AI_SERVICE_URL: must be a valid http:// or https:// URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Invalid AI_SERVICE_URL protocol "${parsed.protocol}": expected http: or https:.`,
    );
  }

  return parsed.toString().replace(/\/+$/, "");
}

function parseTimeoutMs(raw: string | undefined): number {
  if (!raw?.trim()) {
    return DEFAULT_AI_TIMEOUT_MS;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < 100 || parsed > 60_000) {
    return DEFAULT_AI_TIMEOUT_MS;
  }
  return parsed;
}

@Injectable()
export class AiTriageService {
  private readonly logger = new Logger(AiTriageService.name);
  private readonly baseUrl: string | null;
  private readonly internalToken: string | null;
  private readonly timeoutMs: number;

  constructor() {
    const rawUrl = process.env.AI_SERVICE_URL?.trim();
    this.baseUrl = rawUrl && rawUrl.length > 0 ? validateAiServiceUrl(rawUrl) : null;
    const rawToken = process.env.AI_INTERNAL_TOKEN?.trim();
    this.internalToken = rawToken && rawToken.length > 0 ? rawToken : null;
    this.timeoutMs = parseTimeoutMs(process.env.AI_TIMEOUT_MS);
  }

  isConfigured(): boolean {
    return this.baseUrl !== null;
  }

  /**
   * Scores with the TypeScript rules, then asks `apps/ai` to explain the result. The score and
   * severity never depend on the AI service, so an outage only costs the written explanation.
   */
  async analyzeIp(
    organizationId: string,
    attackerIp: string,
    profile: IpProfile,
    batchEvents: readonly NormalizedEventFields[],
  ): Promise<ThreatAssessment> {
    const rules = scoreProfileHeuristic(profile, batchEvents);
    if (!this.baseUrl) {
      return rules;
    }

    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (this.internalToken) {
      headers.authorization = `Bearer ${this.internalToken}`;
    }

    const payload = {
      organization_id: organizationId,
      attacker_ip: attackerIp,
      profile,
      rules: {
        risk_score: rules.riskScore,
        severity: rules.severity,
        title: rules.title,
        signals: rules.signals,
        findings: rules.findings,
        mitre_techniques: rules.mitreTechniques,
      },
      events: batchEvents.slice(-MAX_EVENTS_FOR_AI).map((event) => ({
        timestamp: event.timestamp.toISOString(),
        source_layer: event.sourceLayer,
        service_name: event.serviceName ?? null,
        dst_port: event.dstPort ?? null,
        username: event.username ?? null,
        http_method: event.httpMethod ?? null,
        endpoint: event.endpoint ?? null,
        status_code: event.statusCode ?? null,
        action: event.action ?? null,
        outcome: event.outcome ?? null,
        severity_initial: event.severityInitial ?? null,
        raw_message: event.rawMessage ?? null,
      })),
    };

    try {
      const response = await fetch(`${this.baseUrl}/ai/v1/analyze`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (!response.ok) {
        this.logger.warn(
          `AI service returned HTTP ${response.status} for ${attackerIp}; using the rule-based explanation`,
        );
        return rules;
      }

      const json: unknown = await response.json();
      const parsed = AiAnalyzeResponseSchema.safeParse(json);
      if (!parsed.success) {
        this.logger.warn(
          `AI service returned invalid response payload for ${attackerIp}; using the rule-based explanation`,
        );
        return rules;
      }

      return {
        riskScore: rules.riskScore,
        severity: rules.severity,
        title: parsed.data.title,
        mitreTactics: parsed.data.mitre_tactics,
        mitreTechniques: parsed.data.mitre_techniques,
        aiStoryline: parsed.data.ai_storyline ?? null,
        remediationSteps: parsed.data.remediation_steps,
        analysisSource: parsed.data.analysis_source,
      };
    } catch (error) {
      this.logger.warn(
        `AI triage request failed for ${attackerIp}, using the rule-based explanation: ${error instanceof Error ? error.message : String(error)}`,
      );
      return rules;
    }
  }
}
