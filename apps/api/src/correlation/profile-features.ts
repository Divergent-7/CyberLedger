/**
 * Model input features for one per-IP profile snapshot.
 *
 * This is the single definition shared by the training-table export (`lab export`, #52) and
 * live model scoring (#53): both call `buildFeatureRow` on an `IpProfile` built by the
 * production window code, so the model trains on exactly the numbers it later sees live.
 *
 * Every feature is derived from the profile alone. The IP, timestamps, session ids and rule
 * scores are deliberately not features (#50). `FEATURE_NAMES` is the column order of
 * `features.json`; append new features at the end and never reorder existing ones.
 */
import type { IpProfile } from "./ip-profile.types.js";

export const FEATURE_NAMES = [
  "total_events",
  "minutes_active",
  "events_per_min",
  "firewall_blocks",
  "http_responses",
  "http_4xx",
  "http_5xx",
  "auth_failures",
  "auth_successes",
  "app_errors",
  "error_ratio",
  "distinct_layers",
  "distinct_ports",
  "distinct_paths",
  "distinct_usernames",
  "distinct_hosts",
  "sensitive_probes",
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];
export type FeatureRow = Record<FeatureName, number>;

const MINUTE_MS = 60_000;

/** `max(1, (lastSeen − firstSeen) / 60 s)`: a burst inside one minute counts as one minute. */
export function minutesActive(profile: Pick<IpProfile, "firstSeenAt" | "lastSeenAt">): number {
  const spanMs = Date.parse(profile.lastSeenAt) - Date.parse(profile.firstSeenAt);
  return Number.isFinite(spanMs) ? Math.max(1, spanMs / MINUTE_MS) : 1;
}

/** One feature row, with keys in `FEATURE_NAMES` order. */
export function buildFeatureRow(profile: IpProfile): FeatureRow {
  const { counters } = profile;
  const minutes = minutesActive(profile);
  const httpErrors = counters.http4xx + counters.http5xx;
  return {
    total_events: profile.totalEvents,
    minutes_active: minutes,
    events_per_min: profile.totalEvents / minutes,
    firewall_blocks: counters.firewallBlocks,
    http_responses: counters.httpResponses,
    http_4xx: counters.http4xx,
    http_5xx: counters.http5xx,
    auth_failures: counters.authFailures,
    auth_successes: counters.authSuccesses,
    app_errors: counters.appErrors,
    error_ratio: counters.httpResponses > 0 ? httpErrors / counters.httpResponses : 0,
    distinct_layers: profile.layersTouched.length,
    distinct_ports: profile.targetedPorts.length,
    distinct_paths: profile.targetedPaths.length,
    distinct_usernames: profile.targetedUsernames.length,
    distinct_hosts: profile.targetedHosts.length,
    sensitive_probes: counters.sensitiveProbes,
  };
}

/** The feature values as an array in `FEATURE_NAMES` order (what a model's `X` row holds). */
export function featureVector(row: FeatureRow): number[] {
  return FEATURE_NAMES.map((name) => row[name]);
}
