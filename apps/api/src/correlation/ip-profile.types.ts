import type { LogSourceLayer, TimelineDigestEntry } from "../database/schema.js";

export interface IpProfileCounters {
  readonly firewallBlocks: number;
  /** Events that carried an HTTP status code (any class); the denominator of `error_ratio`. */
  readonly httpResponses: number;
  readonly http4xx: number;
  readonly http5xx: number;
  readonly authFailures: number;
  /** Successful logins (SSH `ssh_login`, Windows `win_logon`, app login/auth actions). */
  readonly authSuccesses: number;
  readonly appErrors: number;
  /**
   * Requests to sensitive paths, counted per event. `targetedPaths` is capped at 50, so a
   * probe that arrives after a scan of other paths can be missing from it.
   */
  readonly sensitiveProbes: number;
}

/** What the address did, beyond plain totals. Only the models read these (`profile-features.ts`). */
export interface IpProfileBehavior {
  readonly blockedPorts: number;
  /** Different paths that answered 4xx, without their query strings. */
  readonly distinct4xxPaths: number;
  /** Most HTTP 4xx responses in one 5-minute bucket. */
  readonly peak4xxPerBucket: number;
  /** Failed logins, one per password tried. */
  readonly loginAttempts: number;
  readonly loginAttemptsPeakPerMinute: number;
  /** Failed logins that came less than 1.5 s after the previous one. */
  readonly fastLoginAttempts: number;
  readonly loginAttemptUsernames: number;
  /** Longest run of failed logins without a success in between, first to last, in minutes. */
  readonly loginFailureStreakMinutes: number;
}

export interface IpProfile {
  readonly organizationId: string;
  readonly ip: string;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly totalEvents: number;
  readonly counters: IpProfileCounters;
  readonly behavior: IpProfileBehavior;
  readonly layersTouched: LogSourceLayer[];
  readonly targetedPorts: number[];
  readonly targetedPaths: string[];
  readonly targetedUsernames: string[];
  readonly targetedHosts: string[];
  readonly timeline: TimelineDigestEntry[];
}
