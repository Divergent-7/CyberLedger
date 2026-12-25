/** Combines the rule score with the anomaly model's score (#53). */
import type { IncidentFlaggedBy } from "../database/schema.js";
import {
  INCIDENT_CREATION_THRESHOLD,
  type RuleAssessment,
  severityFromRiskScore,
  type ThreatAssessment,
} from "./fallback-scorer.js";

/** Points added when the model finds an address unusual. */
export const MODEL_POINTS = 15;

/** What `apps/ai` returns when it has a model. Both thresholds come from `metadata.json`. */
export interface ModelResult {
  readonly score: number;
  readonly threshold: number;
  readonly thresholdHigh: number;
}

/** A `ThreatAssessment` whose `riskScore` may include model points. */
export interface CombinedAssessment extends ThreatAssessment {
  /** The rules alone. Auto-block reads this one, so the model can never block an address. */
  readonly ruleScore: number;
  readonly modelScore: number | null;
  readonly modelFlagged: boolean;
}

/**
 * `risk = min(100, rule + (score >= threshold ? MODEL_POINTS : 0))`. When the rules alone would
 * not open an incident, the model needs `thresholdHigh`, and then it always opens one.
 */
export function combineScores(
  rules: RuleAssessment,
  model: ModelResult | null = null,
): CombinedAssessment {
  const { signals: _signals, findings: _findings, ...assessment } = rules;
  const ruleScore = rules.riskScore;
  const rulesFlagged = ruleScore >= INCIDENT_CREATION_THRESHOLD;
  const modelFlagged =
    model !== null && model.score >= (rulesFlagged ? model.threshold : model.thresholdHigh);
  const riskScore = modelFlagged
    ? Math.min(100, Math.max(ruleScore + MODEL_POINTS, INCIDENT_CREATION_THRESHOLD))
    : ruleScore;

  return {
    ...assessment,
    riskScore,
    severity: severityFromRiskScore(riskScore),
    ruleScore,
    modelScore: model?.score ?? null,
    modelFlagged,
  };
}

/** `model` means the rules alone would not have opened the incident. */
export function incidentFlaggedBy(ruleScore: number, modelFlagged: boolean): IncidentFlaggedBy {
  if (!modelFlagged) {
    return "rules";
  }
  return ruleScore >= INCIDENT_CREATION_THRESHOLD ? "both" : "model";
}
