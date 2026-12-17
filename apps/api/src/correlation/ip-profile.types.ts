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
}

export interface IpProfile {
  readonly organizationId: string;
  readonly ip: string;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly totalEvents: number;
  readonly counters: IpProfileCounters;
  readonly layersTouched: LogSourceLayer[];
  readonly targetedPorts: number[];
  readonly targetedPaths: string[];
  readonly targetedUsernames: string[];
  readonly targetedHosts: string[];
  readonly timeline: TimelineDigestEntry[];
}
