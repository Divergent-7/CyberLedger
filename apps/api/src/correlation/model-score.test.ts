import { describe, expect, it } from "bun:test";

import type { RuleAssessment } from "./fallback-scorer.js";
import { combineScores, incidentFlaggedBy } from "./model-score.js";

function rules(riskScore: number): RuleAssessment {
  return {
    riskScore,
    severity: "low",
    title: "Suspicious telemetry activity from 203.0.113.45",
    mitreTactics: [],
    mitreTechniques: [],
    aiStoryline: null,
    remediationSteps: [],
    analysisSource: "heuristic_fallback",
    signals: [],
    findings: [],
  };
}

const model = (score: number) => ({ score, threshold: 0.95, thresholdHigh: 0.99 });

describe("combineScores", () => {
  it.each([
    // [rule score, model score, risk score, severity, flagged]
    [50, null, 50, "medium", false],
    [50, 0.94, 50, "medium", false],
    [50, 0.95, 65, "high", true],
    [95, 0.95, 100, "critical", true],
    // The rules alone would not open these, so the model needs its high threshold.
    [39, 0.98, 39, "low", false],
    [39, 0.99, 54, "medium", true],
    [0, 0.99, 40, "medium", true],
    [0, null, 0, "low", false],
  ] as const)("rule %p and model %p give risk %p", (rule, score, risk, severity, flagged) => {
    const combined = combineScores(rules(rule), score === null ? null : model(score));
    expect(combined).toMatchObject({
      riskScore: risk,
      severity,
      ruleScore: rule,
      modelScore: score,
      modelFlagged: flagged,
    });
  });
});

describe("incidentFlaggedBy", () => {
  it("names the model only when the rules alone would not have opened the incident", () => {
    expect(incidentFlaggedBy(40, false)).toBe("rules");
    expect(incidentFlaggedBy(40, true)).toBe("both");
    expect(incidentFlaggedBy(39, true)).toBe("model");
  });
});
