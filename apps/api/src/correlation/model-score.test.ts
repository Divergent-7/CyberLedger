import { describe, expect, it } from "bun:test";

import type { RuleAssessment } from "./fallback-scorer.js";
import { combineScores, incidentFlaggedBy, type ScoreContext } from "./model-score.js";

function rules(riskScore: number, signals: string[] = []): RuleAssessment {
  return {
    riskScore,
    severity: "low",
    title: "Suspicious telemetry activity from 203.0.113.45",
    mitreTactics: [],
    mitreTechniques: [],
    aiStoryline: null,
    remediationSteps: [],
    analysisSource: "heuristic_fallback",
    signals,
    findings: [],
  };
}

const model = (score: number, thresholdLow: number | null = 0.2) => ({
  score,
  thresholdLow,
  threshold: 0.95,
  thresholdHigh: 0.99,
});
const context: ScoreContext = { layersTouched: ["nginx", "linux_auth"], autoBlockFrom: null };

describe("combineScores", () => {
  it.each([
    // [rule score, model score, risk score, severity, flagged]
    [50, null, 50, "medium", false],
    [50, 0.94, 50, "medium", false],
    // Sure it is normal: a medium score no longer opens an incident, a high one still does.
    [40, 0.19, 39, "low", false],
    [64, 0.19, 39, "low", false],
    [64, 0.2, 64, "medium", false],
    [65, 0, 65, "high", false],
    [20, 0, 20, "low", false],
    [50, 0.95, 65, "high", true],
    [95, 0.95, 100, "critical", true],
    // The rules alone would not open these, so the model needs its high threshold.
    [39, 0.98, 39, "low", false],
    [39, 0.99, 54, "medium", true],
    [0, 0.99, 40, "medium", true],
    [0, null, 0, "low", false],
  ] as const)("rule %p and model %p give risk %p", (rule, score, risk, severity, flagged) => {
    const combined = combineScores(rules(rule, ["auth_failures", "http_404_burst"]), context, {
      attack: score === null ? null : model(score),
    });
    expect(combined).toMatchObject({
      riskScore: risk,
      severity,
      ruleScore: rule,
      modelScore: score,
      modelFlagged: flagged,
    });
  });
});

describe("what the model may not lower", () => {
  const risk = (signals: string[], changes: Partial<ScoreContext> = {}, low: number | null = 0.2) =>
    combineScores(rules(50, signals), { ...context, ...changes }, { attack: model(0, low) })
      .riskScore;

  it("lowers a score made only of signals it learned", () => {
    expect(risk(["high_velocity", "firewall_blocks"])).toBe(39);
  });

  it.each([
    "sqli",
    "command_injection",
    "sensitive_probe",
    "http_5xx",
    "app_errors",
    "sudo_failure",
    "account_compromise",
    "a_rule_added_later",
  ])("leaves a score with %p alone", (signal) => {
    expect(risk(["high_velocity", signal])).toBe(50);
  });

  it("leaves an address seen by a custom app alone", () => {
    expect(risk([], { layersTouched: ["nginx", "custom_app"] })).toBe(50);
  });

  it("leaves a score that auto-block acts on alone", () => {
    expect(risk([], { autoBlockFrom: 50 })).toBe(50);
    expect(risk([], { autoBlockFrom: 51 })).toBe(39);
  });

  it("never lowers anything with a model that has no low threshold", () => {
    expect(risk([], {}, null)).toBe(50);
  });
});

describe("the outlier model", () => {
  const outlier = (score: number) => model(score, null);
  const combine = (rule: number, attackScore: number | null, outlierScore: number) =>
    combineScores(rules(rule, ["port_scan"]), context, {
      attack: attackScore === null ? null : model(attackScore),
      outlier: outlier(outlierScore),
    });

  it.each([
    // [rule score, attack model, outlier model, risk score, flagged, shown model score]
    [20, 0.01, 0.99, 40, true, 0.99],
    [20, 0.01, 0.98, 20, false, 0.01],
    [50, 0.5, 0.95, 65, true, 0.95],
    // Both models flag it: the points are added once.
    [50, 0.96, 0.99, 65, true, 0.96],
    // The attack model alone would have lowered these to 39.
    [50, 0.01, 0.95, 65, true, 0.95],
    [50, 0.01, 0.94, 39, false, 0.01],
    [50, null, 0, 50, false, null],
  ] as const)(
    "rule %p, attack model %p and outlier model %p give risk %p",
    (rule, attackScore, outlierScore, riskScore, modelFlagged, modelScore) => {
      expect(combine(rule, attackScore, outlierScore)).toMatchObject({
        riskScore,
        modelFlagged,
        modelScore,
        ruleScore: rule,
      });
    },
  );
});

describe("incidentFlaggedBy", () => {
  it("names the model only when the rules alone would not have opened the incident", () => {
    expect(incidentFlaggedBy(40, false)).toBe("rules");
    expect(incidentFlaggedBy(40, true)).toBe("both");
    expect(incidentFlaggedBy(39, true)).toBe("model");
  });
});
