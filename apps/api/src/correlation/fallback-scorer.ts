import type { IncidentAnalysisSource, IncidentSeverity } from "../database/schema.js";
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import type { IpProfile } from "./ip-profile.types.js";

export type ThreatAnalysisSource = IncidentAnalysisSource;

export interface ThreatAssessment {
  readonly riskScore: number;
  readonly severity: IncidentSeverity;
  readonly title: string;
  readonly mitreTactics: string[];
  readonly mitreTechniques: string[];
  readonly aiStoryline: string | null;
  readonly remediationSteps: string[];
  readonly analysisSource: ThreatAnalysisSource;
}

export const INCIDENT_CREATION_THRESHOLD = 40;

/** Auth failures in the profile window after which a successful login implies compromise. */
export const COMPROMISE_AUTH_FAILURE_THRESHOLD = 5;
/** Floor applied to a likely account compromise so it always lands in "critical" (>= 85). */
export const COMPROMISE_MIN_RISK_SCORE = 90;

const SENSITIVE_PATH_PATTERNS: readonly RegExp[] = [
  /\/\.env\b/i,
  /\/\.git\b/i,
  /\/wp-login\.php/i,
  /\/wp-admin\b/i,
  /\/phpmyadmin\b/i,
  /\/xmlrpc\.php/i,
  /\.\.\//,
  /\/etc\/passwd/i,
  /union\s+(?:all\s+)?select/i,
  /<script/i,
];

export function severityFromRiskScore(riskScore: number): IncidentSeverity {
  if (riskScore >= 85) {
    return "critical";
  }
  if (riskScore >= 65) {
    return "high";
  }
  if (riskScore >= 40) {
    return "medium";
  }
  return "low";
}

const PERCENT_ENCODED_RUN = /(?:%[0-9a-f]{2})+/gi;

/**
 * One `application/x-www-form-urlencoded` decode pass: `+` becomes a space, then each run of
 * `%XX` escapes is decoded. A run that is not valid UTF-8 (or a stray `%`) is left as-is, so
 * malformed input never throws and never hides the well-formed payload next to it.
 */
function decodeUrlOnce(value: string): string {
  return value.replace(/\+/g, " ").replace(PERCENT_ENCODED_RUN, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/** The raw path plus its single- and double-decoded forms (deduplicated). */
export function urlDecodedVariants(raw: string): string[] {
  const variants = [raw];
  let current = raw;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = decodeUrlOnce(current);
    if (decoded === current) {
      break;
    }
    variants.push(decoded);
    current = decoded;
  }
  return variants;
}

export function hasSensitiveWebProbe(paths: readonly string[]): boolean {
  return paths.some((path) =>
    urlDecodedVariants(path).some((variant) =>
      SENSITIVE_PATH_PATTERNS.some((pattern) => pattern.test(variant)),
    ),
  );
}

export function scoreProfileHeuristic(
  profile: IpProfile,
  batchEvents: readonly NormalizedEventFields[] = [],
): ThreatAssessment {
  let score = 0;
  const tactics = new Set<string>();
  const techniques = new Set<string>();
  const findings: string[] = [];
  const remediation: string[] = [];

  const { firewallBlocks, http4xx, http5xx, authFailures, authSuccesses, appErrors } =
    profile.counters;

  // 1. Firewall & port reconnaissance
  if (firewallBlocks >= 25) {
    score += 35;
  } else if (firewallBlocks >= 10) {
    score += 25;
  } else if (firewallBlocks >= 3) {
    score += 15;
  }

  if (profile.targetedPorts.length >= 6) {
    score += 25;
    tactics.add("TA0043");
    techniques.add("T1595");
    findings.push(`probed ${profile.targetedPorts.length} distinct ports`);
  } else if (profile.targetedPorts.length >= 3) {
    score += 15;
    tactics.add("TA0043");
    techniques.add("T1595");
    findings.push(`scanned ${profile.targetedPorts.length} ports`);
  } else if (firewallBlocks >= 3) {
    tactics.add("TA0043");
    techniques.add("T1595");
    findings.push(`triggered ${firewallBlocks} firewall blocks`);
  }

  // 2. Credential access / SSH or login brute force
  if (authFailures >= 10) {
    score += 45;
  } else if (authFailures >= 5) {
    score += 35;
  } else if (authFailures >= 3) {
    score += 25;
  }

  if (authFailures >= 3) {
    tactics.add("TA0006");
    techniques.add("T1110");
    findings.push(`recorded ${authFailures} authentication failures`);
    remediation.push(
      `Audit authentication logs and enforce key-only / MFA login for targeted accounts (${profile.targetedUsernames.slice(0, 5).join(", ") || "ssh/app"})`,
    );
  }

  if (profile.targetedUsernames.length >= 2) {
    score += 10;
    tactics.add("TA0006");
    techniques.add("T1110");
  }

  // 3. Web probing & public-facing application exploitation
  if (http4xx >= 15) {
    score += 25;
  } else if (http4xx >= 5) {
    score += 15;
  }

  if (http5xx >= 5) {
    score += 25;
  } else if (http5xx >= 2) {
    score += 15;
  }

  const sensitiveProbe =
    profile.counters.sensitiveProbes > 0 || hasSensitiveWebProbe(profile.targetedPaths);
  if (sensitiveProbe) {
    score += 20;
    tactics.add("TA0001");
    techniques.add("T1190");
    findings.push("probed sensitive web endpoints");
    remediation.push("Verify reverse-proxy rules deny access to sensitive paths and dotfiles");
  } else if (http4xx >= 5 || http5xx >= 2) {
    tactics.add("TA0001");
    techniques.add("T1190");
    findings.push(`generated ${http4xx} HTTP 4xx and ${http5xx} HTTP 5xx responses`);
  }

  // 4. Application runtime errors & explicit high/critical signals
  if (appErrors >= 10) {
    score += 25;
  } else if (appErrors >= 3) {
    score += 15;
  }

  if (appErrors >= 3) {
    findings.push(`caused ${appErrors} application errors`);
  }

  let hasCritical = false;
  let hasHigh = false;
  for (const event of batchEvents) {
    if (event.severityInitial === "critical") {
      hasCritical = true;
    } else if (event.severityInitial === "high") {
      hasHigh = true;
    }
  }
  if (hasCritical) {
    score += 25;
  } else if (hasHigh) {
    score += 15;
  }

  // 5. Cross-layer kill-chain correlation bonus
  if (profile.layersTouched.length >= 4) {
    score += 35;
  } else if (profile.layersTouched.length >= 3) {
    score += 25;
  } else if (profile.layersTouched.length >= 2) {
    score += 15;
  }

  // 6. Successful login after repeated failures: the brute force likely worked.
  const likelyCompromise = authSuccesses > 0 && authFailures >= COMPROMISE_AUTH_FAILURE_THRESHOLD;
  if (likelyCompromise) {
    score = Math.max(score, COMPROMISE_MIN_RISK_SCORE);
    tactics.add("TA0001");
    techniques.add("T1078");
    findings.unshift(
      `logged in successfully ${authSuccesses} time(s) after ${authFailures} authentication failures (likely compromised account; escalated to critical)`,
    );
    remediation.unshift(
      `Treat ${profile.targetedUsernames.slice(0, 5).join(", ") || "the targeted accounts"} as compromised: terminate active sessions, rotate credentials, and review post-login activity`,
    );
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(score)));
  const severity = severityFromRiskScore(riskScore);

  if (riskScore >= INCIDENT_CREATION_THRESHOLD) {
    remediation.unshift(`Block ${profile.ip} across monitored hosts via SOAR mitigation`);
  }

  const title = buildIncidentTitle(profile, {
    likelyCompromise,
    authFailures,
    firewallBlocks,
    sensitiveProbe,
    http4xx,
    http5xx,
  });

  const storyline =
    findings.length > 0
      ? `Source ${profile.ip} ${findings.join(", ")} across ${profile.layersTouched.join(", ") || "1"} layer(s) (${profile.totalEvents} correlated events in the rolling 1h window). Scored by deterministic fallback heuristics.`
      : `Source ${profile.ip} generated ${profile.totalEvents} event(s) across ${profile.layersTouched.join(", ") || "unknown"} layer(s) in the rolling 1h window.`;

  return {
    riskScore,
    severity,
    title,
    mitreTactics: [...tactics],
    mitreTechniques: [...techniques],
    aiStoryline: storyline,
    remediationSteps: remediation,
    analysisSource: "heuristic_fallback",
  };
}

function buildIncidentTitle(
  profile: IpProfile,
  signals: {
    likelyCompromise: boolean;
    authFailures: number;
    firewallBlocks: number;
    sensitiveProbe: boolean;
    http4xx: number;
    http5xx: number;
  },
): string {
  if (signals.likelyCompromise) {
    return `Likely account compromise: successful login after brute force from ${profile.ip}`;
  }
  if (profile.layersTouched.length >= 2) {
    return `Multi-layer attack activity from ${profile.ip} (${profile.layersTouched.join(" + ")})`;
  }
  if (signals.authFailures >= 3) {
    return `Credential brute-force attempts from ${profile.ip}`;
  }
  if (signals.sensitiveProbe) {
    return `Sensitive web endpoint probing from ${profile.ip}`;
  }
  if (signals.firewallBlocks >= 3 || profile.targetedPorts.length >= 3) {
    return `Network reconnaissance and port scanning from ${profile.ip}`;
  }
  if (signals.http4xx >= 5 || signals.http5xx >= 2) {
    return `Elevated HTTP error burst from ${profile.ip}`;
  }
  return `Suspicious telemetry activity from ${profile.ip}`;
}
