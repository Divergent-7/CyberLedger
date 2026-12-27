/**
 * Failed logins counted per password tried, for the model inputs.
 *
 * `auth_failures` counts log lines: one wrong password for an unknown SSH user writes both
 * `Invalid user` and `Failed password`. Here that is one attempt.
 */
import type { NormalizedEventFields } from "../ingest/normalizer/parsers.js";
import type { IpProfileBehavior } from "./ip-profile.types.js";

/** Login results kept per bucket, newest first. */
export const MAX_LOGIN_RESULTS = 100;
const FAST_ATTEMPT_MS = 1_500;
const MINUTE_MS = 60_000;

export interface LoginResult {
  readonly timeMs: number;
  /** `unknown_user`: sshd named an unknown user, which may or may not be followed by a password. */
  readonly result: "success" | "failed" | "unknown_user";
  /** The client's port. sshd writes the same one on every line of a connection. */
  readonly srcPort: number | null;
  readonly username: string | null;
}

export function loginResultOf(
  event: NormalizedEventFields,
  timeMs: number,
  failed: boolean,
): LoginResult {
  const failure = event.action === "ssh_invalid_user" ? "unknown_user" : "failed";
  return {
    timeMs,
    result: failed ? failure : "success",
    srcPort: event.srcPort ?? null,
    username: event.username?.slice(0, 120) ?? null,
  };
}

/** Lines that count as an attempt or a success, oldest first. */
function countedLogins(logins: readonly LoginResult[]): LoginResult[] {
  const sorted = [...logins].sort((a, b) => a.timeMs - b.timeMs);
  const triedPassword = new Set(
    sorted.filter((login) => login.result === "failed").map((login) => login.srcPort),
  );
  const counted = new Set<number | null>();
  return sorted.filter((login) => {
    if (login.result !== "unknown_user" || login.srcPort === null) {
      return true;
    }
    if (triedPassword.has(login.srcPort) || counted.has(login.srcPort)) {
      return false;
    }
    counted.add(login.srcPort);
    return true;
  });
}

type LoginBehavior = Pick<
  IpProfileBehavior,
  | "loginAttempts"
  | "loginAttemptsPeakPerMinute"
  | "fastLoginAttempts"
  | "loginAttemptUsernames"
  | "loginFailureStreakMinutes"
>;

export function summarizeLogins(logins: readonly LoginResult[]): LoginBehavior {
  const attempts: number[] = [];
  const usernames = new Set<string | null>();
  let streakStartMs: number | null = null;
  let longestStreakMs = 0;
  for (const login of countedLogins(logins)) {
    if (login.result === "success") {
      streakStartMs = null;
      continue;
    }
    attempts.push(login.timeMs);
    usernames.add(login.username);
    streakStartMs ??= login.timeMs;
    longestStreakMs = Math.max(longestStreakMs, login.timeMs - streakStartMs);
  }

  let peak = 0;
  let oldest = 0;
  attempts.forEach((timeMs, index) => {
    while (timeMs - (attempts[oldest] ?? timeMs) > MINUTE_MS) {
      oldest += 1;
    }
    peak = Math.max(peak, index - oldest + 1);
  });

  return {
    loginAttempts: attempts.length,
    loginAttemptsPeakPerMinute: peak,
    fastLoginAttempts: attempts.filter(
      (timeMs, index) => index > 0 && timeMs - (attempts[index - 1] ?? 0) < FAST_ATTEMPT_MS,
    ).length,
    loginAttemptUsernames: usernames.size,
    loginFailureStreakMinutes: longestStreakMs / MINUTE_MS,
  };
}
