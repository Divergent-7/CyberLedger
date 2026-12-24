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

/** What the rules decided, plus the evidence `apps/ai` needs to explain it. */
export interface RuleAssessment extends ThreatAssessment {
  /** Machine-readable tags, matched against the MITRE knowledge base in `apps/ai`. */
  readonly signals: string[];
  /** Human-readable evidence, most important first. */
  readonly findings: string[];
}

export const INCIDENT_CREATION_THRESHOLD = 40;

/** Auth failures in the profile window after which a successful login implies compromise. */
export const COMPROMISE_AUTH_FAILURE_THRESHOLD = 5;
/** Floor applied to a likely account compromise so it always lands in "critical" (>= 85). */
export const COMPROMISE_MIN_RISK_SCORE = 90;

/**
 * Attack payloads and probes looked for in request text, most points first. This is the only
 * list: scoring, the `sensitiveProbes` counter and `lab export` all use it.
 */
const TEXT_DETECTIONS = [
  {
    kind: "commandInjection",
    pattern:
      /;\s*(?:cat|id|whoami|curl|wget|bash|sh)\b|\$\((?:[^)$]|\$(?!\()|\$\((?=\)))+\)|`[^`]+`|\|\s*(?:sh|bash)\b/i,
    points: 42,
    signals: ["rce", "command_injection", "web_exploit"],
    techniques: ["T1190"],
    finding: "attempted remote command injection",
  },
  {
    kind: "sqlInjection",
    pattern:
      /(?:\b|\d)union\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|--\s*$|information_schema|sleep\(\d+\)/i,
    points: 36,
    signals: ["sqli", "web_exploit"],
    techniques: ["T1190"],
    finding: "sent SQL injection payload signatures",
  },
  {
    kind: "pathTraversal",
    pattern: /\.\.\/|%2e%2e%2f|\/etc\/passwd|\/etc\/shadow|\/proc\/self/i,
    points: 30,
    signals: ["path_traversal", "sensitive_probe"],
    techniques: ["T1083", "T1190"],
    finding: "attempted directory path traversal",
  },
  {
    kind: "xss",
    pattern: /<script\b|javascript:|onerror\s*=|onload\s*=/i,
    points: 22,
    signals: ["xss", "web_exploit"],
    techniques: ["T1190"],
    finding: "injected cross-site scripting patterns",
  },
  {
    kind: "sensitivePath",
    pattern:
      /\/\.env\b|\/\.git\b|\/wp-login\.php|\/wp-admin\b|\/wp-config\.php|\/phpmyadmin\b|\/xmlrpc\.php/i,
    points: 20,
    signals: ["dotfile_probe", "sensitive_probe"],
    techniques: ["T1083", "T1190"],
    finding: "probed sensitive dotfiles or admin panels",
  },
] as const;

type TextDetectionKind = (typeof TEXT_DETECTIONS)[number]["kind"];

/** Points for `counters.sensitiveProbes` when the matching text itself is no longer visible. */
const HIDDEN_PROBE_POINTS = 20;

const TACTIC_BY_TECHNIQUE = {
  T1046: "TA0007",
  T1078: "TA0001",
  T1083: "TA0007",
  T1110: "TA0006",
  "T1110.004": "TA0006",
  T1190: "TA0001",
  T1498: "TA0040",
  T1548: "TA0004",
  T1595: "TA0043",
} as const;
type RuleTechnique = keyof typeof TACTIC_BY_TECHNIQUE;

const DB_AND_ADMIN_PORTS = new Set([22, 23, 3306, 5432, 6379, 27017, 3389, 5900, 9200]);
const PRIVILEGED_USERNAMES = new Set(["root", "admin", "administrator"]);
const HIGH_VELOCITY_EVENTS = 120;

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
const UTF8 = new TextDecoder("utf-8", { ignoreBOM: true });

/**
 * One `application/x-www-form-urlencoded` decode pass: `+` becomes a space, then each run of
 * `%XX` escapes is decoded. Invalid UTF-8 becomes U+FFFD, so a stray byte such as `%FF` cannot
 * hide the payload next to it; a stray `%` is left as-is.
 */
function decodeUrlOnce(value: string): string {
  return value
    .replace(/\+/g, " ")
    .replace(PERCENT_ENCODED_RUN, (run) =>
      UTF8.decode(Uint8Array.from(run.slice(1).split("%"), (hex) => Number.parseInt(hex, 16))),
    );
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

/** Separators (0x1C-0x1F, 0x85) that some parsers accept as a space but JavaScript's `\s` does not. */
// eslint-disable-next-line no-control-regex -- matching these control characters is the point
const EXTRA_WHITESPACE = /[\u001c-\u001f\u0085]/g;

/** Every kind of attack text found in `texts`, raw or URL-encoded up to twice. */
function detectAttackText(texts: Iterable<string>): Set<TextDetectionKind> {
  const found = new Set<TextDetectionKind>();
  for (const text of new Set(texts)) {
    for (const decoded of urlDecodedVariants(text)) {
      const variant = decoded.replace(EXTRA_WHITESPACE, " ");
      for (const { kind, pattern } of TEXT_DETECTIONS) {
        if (!found.has(kind) && pattern.test(variant)) {
          found.add(kind);
        }
      }
    }
    if (found.size === TEXT_DETECTIONS.length) {
      break;
    }
  }
  return found;
}

export function hasSensitiveWebProbe(paths: readonly string[]): boolean {
  return detectAttackText(paths).size > 0;
}

function collectRequestTexts(
  profile: IpProfile,
  batchEvents: readonly NormalizedEventFields[],
): string[] {
  return [
    ...profile.targetedPaths,
    ...profile.timeline.flatMap((entry) => [entry.endpoint, entry.summary]),
    ...batchEvents.flatMap((event) => [event.endpoint, event.rawMessage]),
  ].filter((text): text is string => Boolean(text));
}

function isFailedSudo(event: NormalizedEventFields): boolean {
  return (
    (event.outcome === "failure" || event.outcome === "denied") &&
    (event.action?.toLowerCase().includes("sudo") === true ||
      event.serviceName?.toLowerCase() === "sudo")
  );
}

/** Points of the first `[minimum, points]` step that `value` reaches. Steps go high to low. */
function pointsFor(value: number, steps: ReadonlyArray<readonly [number, number]>): number {
  return steps.find(([minimum]) => value >= minimum)?.[1] ?? 0;
}

/**
 * The scoring rules. Live triage and `lab export` both call this, and nothing else in the
 * system scores behaviour: `apps/ai` receives the result and only explains it.
 */
export function scoreProfileHeuristic(
  profile: IpProfile,
  batchEvents: readonly NormalizedEventFields[] = [],
): RuleAssessment {
  let score = 0;
  const signals = new Set<string>();
  const techniques = new Set<RuleTechnique>();
  const findings: string[] = [];
  const remediation: string[] = [];
  const flag = (tags: readonly string[], ids: readonly RuleTechnique[] = []) => {
    for (const tag of tags) signals.add(tag);
    for (const id of ids) techniques.add(id);
  };

  const { firewallBlocks, http4xx, http5xx, authFailures, authSuccesses, appErrors } =
    profile.counters;
  const { targetedPorts, targetedUsernames, layersTouched } = profile;
  const accounts = targetedUsernames.slice(0, 5).join(", ");

  // 1. Successful login after repeated failures: the brute force likely worked.
  const likelyCompromise = authSuccesses > 0 && authFailures >= COMPROMISE_AUTH_FAILURE_THRESHOLD;
  if (likelyCompromise) {
    flag(["account_compromise", "auth_success_after_failures"], ["T1078"]);
    findings.push(
      `logged in successfully ${authSuccesses} time(s) after ${authFailures} authentication failures (likely compromised account; escalated to critical)`,
    );
    remediation.push(
      `Treat ${accounts || "the targeted accounts"} as compromised: terminate active sessions, rotate credentials, and review post-login activity`,
    );
  }

  // 2. Firewall & port reconnaissance
  score += pointsFor(firewallBlocks, [
    [25, 32],
    [10, 22],
    [3, 14],
  ]);
  if (firewallBlocks >= 3) {
    flag(["firewall_blocks"], ["T1595"]);
    findings.push(`triggered ${firewallBlocks} firewall blocks`);
  }
  if (firewallBlocks >= 10) {
    flag(["port_scan"]);
  }

  score += pointsFor(targetedPorts.length, [
    [6, 24],
    [3, 15],
  ]);
  if (targetedPorts.length >= 3) {
    flag(["port_scan", "service_discovery"], ["T1595"]);
    findings.push(`probed ${targetedPorts.length} distinct ports`);
  }
  if (targetedPorts.length >= 6) {
    flag(["multi_port"], ["T1046"]);
  }
  if (targetedPorts.filter((port) => DB_AND_ADMIN_PORTS.has(port)).length >= 2) {
    score += 10;
    flag(["database_port_probe"], ["T1046"]);
  }

  // 3. Credential access / SSH or login brute force
  score += pointsFor(authFailures, [
    [15, 46],
    [5, 34],
    [3, 24],
  ]);
  if (authFailures >= 3) {
    flag(["auth_failures"], ["T1110"]);
    findings.push(`generated ${authFailures} authentication failures`);
    remediation.push(
      `Audit authentication logs and enforce key-only / MFA login for targeted accounts (${accounts || "ssh/app"})`,
    );
  }
  if (authFailures >= 5) {
    flag(["ssh_brute"]);
  }

  score += pointsFor(targetedUsernames.length, [
    [3, 14],
    [2, 8],
  ]);
  if (targetedUsernames.length >= 2) {
    flag(["multiple_usernames"], ["T1110"]);
  }
  if (targetedUsernames.length >= 3) {
    flag(["username_spray", "credential_stuffing"], ["T1110.004"]);
    findings.push(`sprayed credentials across ${targetedUsernames.length} usernames`);
  }
  if (targetedUsernames.some((username) => PRIVILEGED_USERNAMES.has(username.toLowerCase()))) {
    score += 5;
    flag(["root_target"]);
  }

  // 4. Attack payloads and probes in request text
  const attackText = detectAttackText(collectRequestTexts(profile, batchEvents));
  for (const detection of TEXT_DETECTIONS) {
    if (attackText.has(detection.kind)) {
      score += detection.points;
      flag(detection.signals, detection.techniques);
      findings.push(detection.finding);
    }
  }
  // `targetedPaths` and the timeline are capped, so after a large scan a probe may survive
  // only in the counter.
  const hiddenProbe = attackText.size === 0 && profile.counters.sensitiveProbes > 0;
  if (hiddenProbe) {
    score += HIDDEN_PROBE_POINTS;
    flag(["sensitive_probe"], ["T1190"]);
    findings.push(`sent ${profile.counters.sensitiveProbes} sensitive or malicious web requests`);
  }
  if (attackText.size > 0 || hiddenProbe) {
    remediation.push("Verify reverse-proxy rules deny access to sensitive paths and dotfiles");
  }

  // 5. HTTP error bursts, application errors, sudo abuse and request rate
  score += pointsFor(http4xx, [
    [20, 24],
    [6, 14],
  ]);
  if (http4xx >= 6) {
    flag(["http_404_burst"], ["T1083"]);
    findings.push(`caused ${http4xx} HTTP 4xx errors`);
  }

  score += pointsFor(http5xx, [
    [5, 24],
    [2, 14],
  ]);
  if (http5xx >= 2) {
    flag(["http_5xx"], ["T1190"]);
    findings.push(`triggered ${http5xx} HTTP 5xx server faults`);
  }

  score += pointsFor(appErrors, [
    [10, 22],
    [3, 12],
  ]);
  if (appErrors >= 3) {
    flag(["app_errors"]);
    findings.push(`caused ${appErrors} application errors`);
  }

  const failedSudo = batchEvents.some(isFailedSudo);
  if (failedSudo) {
    score += 28;
    flag(["sudo_failure", "privilege_escalation"], ["T1548"]);
    findings.push("triggered failed sudo privilege escalation attempts");
  }

  if (
    profile.totalEvents >= HIGH_VELOCITY_EVENTS ||
    batchEvents.some((event) => event.statusCode === 429)
  ) {
    score += 14;
    flag(["high_velocity", "rate_limit_429"], ["T1498"]);
    findings.push(`sustained high request velocity (${profile.totalEvents} events/1h)`);
  }

  if (batchEvents.some((event) => event.severityInitial === "critical")) {
    score += 20;
  } else if (batchEvents.some((event) => event.severityInitial === "high")) {
    score += 12;
  }

  // 6. Cross-layer kill-chain correlation bonus
  score += pointsFor(layersTouched.length, [
    [4, 32],
    [3, 24],
    [2, 14],
  ]);
  if (layersTouched.length >= 3) {
    findings.push(`correlated across ${layersTouched.length} layers (${layersTouched.join(", ")})`);
  }

  if (likelyCompromise) {
    score = Math.max(score, COMPROMISE_MIN_RISK_SCORE);
  }
  const riskScore = Math.min(100, score);

  if (riskScore >= INCIDENT_CREATION_THRESHOLD) {
    remediation.unshift(`Block ${profile.ip} across monitored hosts via SOAR mitigation`);
  }

  const layers = layersTouched.join(", ") || "unknown";
  return {
    riskScore,
    severity: severityFromRiskScore(riskScore),
    title: buildIncidentTitle(profile, attackText, { likelyCompromise, failedSudo, hiddenProbe }),
    mitreTactics: [...new Set([...techniques].map((id) => TACTIC_BY_TECHNIQUE[id]))],
    mitreTechniques: [...techniques],
    aiStoryline: `Source ${profile.ip} ${findings.join(", ") || "sent suspicious events"} across the ${layers} layer(s) (${profile.totalEvents} correlated events in the rolling 1h window). Scored by the detection rules, without an AI explanation.`,
    remediationSteps: remediation,
    analysisSource: "heuristic_fallback",
    signals: [...signals],
    findings,
  };
}

function buildIncidentTitle(
  profile: IpProfile,
  attackText: ReadonlySet<TextDetectionKind>,
  flags: { likelyCompromise: boolean; failedSudo: boolean; hiddenProbe: boolean },
): string {
  const { ip, layersTouched, counters } = profile;
  if (flags.likelyCompromise) {
    return `Likely account compromise: successful login after brute force from ${ip}`;
  }
  if (attackText.has("commandInjection")) {
    return `Remote command injection attempt from ${ip}`;
  }
  if (attackText.has("sqlInjection")) {
    return counters.authFailures >= 3
      ? `SQL injection and brute-force kill chain from ${ip}`
      : `SQL injection attack from ${ip}`;
  }
  if (flags.failedSudo) {
    return `Privilege escalation attempt from ${ip}`;
  }
  if (layersTouched.length >= 2) {
    return `Multi-layer attack progression from ${ip} (${layersTouched.slice(0, 3).join(" + ")})`;
  }
  if (counters.authFailures >= 3) {
    return `Credential brute-force campaign from ${ip}`;
  }
  if (attackText.has("pathTraversal") || attackText.has("sensitivePath") || flags.hiddenProbe) {
    return `Sensitive file and path probing from ${ip}`;
  }
  if (counters.firewallBlocks >= 3 || profile.targetedPorts.length >= 3) {
    return `Perimeter reconnaissance and port scanning from ${ip}`;
  }
  return `Suspicious telemetry activity from ${ip}`;
}
