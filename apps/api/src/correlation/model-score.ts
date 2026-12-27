/** Combines the rule score with the anomaly model's score (#53). */
import type { IncidentFlaggedBy, LogSourceLayer } from "../database/schema.js";
import {
  INCIDENT_CREATION_THRESHOLD,
  type RuleAssessment,
  severityFromRiskScore,
  type ThreatAssessment,
} from "./fallback-scorer.js";

/** Points added, once, when the attack model or the outlier model flags an address. */
export const MODEL_POINTS = 15;

/** The model may only lower a "medium" rule score. From here up, the rules decide alone. */
export const MODEL_LOWERS_BELOW = 65;

/**
 * The rule signals the model learned from in the lab recordings (#49). It never overrules anything
 * else, such as an attack payload, server errors, failed sudo, or a login after many failures. A
 * new rule signal stays out until the model has been trained on it.
 */
const LEARNED_SIGNALS: ReadonlySet<string> = new Set([
  "firewall_blocks",
  "port_scan",
  "service_discovery",
  "multi_port",
  "database_port_probe",
  "auth_failures",
  "ssh_brute",
  "multiple_usernames",
  "username_spray",
  "credential_stuffing",
  "root_target",
  "http_404_burst",
  "high_velocity",
  "rate_limit_429",
]);
const LEARNED_LAYERS: ReadonlySet<LogSourceLayer> = new Set(["firewall", "nginx", "linux_auth"]);

/** What `apps/ai` returns for each model it has. The thresholds come from `metadata.json`. */
export interface ModelResult {
  readonly score: number;
  /** Below this the model is sure the traffic is normal. Null: this model never lowers a score. */
  readonly thresholdLow: number | null;
  readonly threshold: number;
  readonly thresholdHigh: number;
}

export interface ModelResults {
  readonly attack?: ModelResult | null;
  readonly outlier?: ModelResult | null;
}

export interface ScoreContext {
  readonly layersTouched: readonly LogSourceLayer[];
  /** The rule score that auto-block acts on, or null when auto-block is off. */
  readonly autoBlockFrom: number | null;
}

/** A `ThreatAssessment` whose `riskScore` the model may have raised or lowered. */
export interface CombinedAssessment extends ThreatAssessment {
  /** The rules alone. Auto-block reads this one, so the model never causes or prevents a block. */
  readonly ruleScore: number;
  readonly modelScore: number | null;
  readonly modelFlagged: boolean;
}

function modelMayLower(rules: RuleAssessment, context: ScoreContext): boolean {
  return (
    rules.riskScore < Math.min(MODEL_LOWERS_BELOW, context.autoBlockFrom ?? MODEL_LOWERS_BELOW) &&
    rules.signals.every((signal) => LEARNED_SIGNALS.has(signal)) &&
    context.layersTouched.every((layer) => LEARNED_LAYERS.has(layer))
  );
}

/**
 * `attack` learned what the lab attacks look like. `outlier` learned only normal traffic, so it
 * also notices attacks of a kind nobody recorded. It can raise a score but never lower one.
 *
 * - Either model reaches `threshold`: the score gets `MODEL_POINTS`. When the rules alone would not
 *   open an incident, a model needs `thresholdHigh`, and then it always opens one.
 * - `attack` is below `thresholdLow`: it keeps a medium rule score from opening an incident, if
 *   `modelMayLower` and `outlier` does not object by reaching its `threshold`.
 * - Otherwise, and without models, the rule score stands.
 */
export function combineScores(
  rules: RuleAssessment,
  context: ScoreContext,
  { attack = null, outlier = null }: ModelResults = {},
): CombinedAssessment {
  const { signals: _signals, findings: _findings, ...assessment } = rules;
  const ruleScore = rules.riskScore;
  const rulesFlagged = ruleScore >= INCIDENT_CREATION_THRESHOLD;
  const flags = (model: ModelResult | null) =>
    model !== null && model.score >= (rulesFlagged ? model.threshold : model.thresholdHigh);
  const attackFlagged = flags(attack);
  const modelFlagged = attackFlagged || flags(outlier);
  const sureItIsNormal =
    attack !== null &&
    attack.thresholdLow !== null &&
    attack.score < attack.thresholdLow &&
    !(outlier !== null && outlier.score >= outlier.threshold);
  let riskScore = ruleScore;
  if (modelFlagged) {
    riskScore = Math.min(100, Math.max(ruleScore + MODEL_POINTS, INCIDENT_CREATION_THRESHOLD));
  } else if (rulesFlagged && sureItIsNormal && modelMayLower(rules, context)) {
    riskScore = INCIDENT_CREATION_THRESHOLD - 1;
  }

  return {
    ...assessment,
    riskScore,
    severity: severityFromRiskScore(riskScore),
    ruleScore,
    // The score of the model that flagged the address, so an incident shows why it was opened.
    modelScore: (modelFlagged && !attackFlagged ? outlier : attack)?.score ?? null,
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
