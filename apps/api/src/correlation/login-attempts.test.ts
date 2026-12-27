import { describe, expect, it } from "bun:test";

import { type LoginResult, summarizeLogins } from "./login-attempts.js";

const SECOND = 1_000;

function login(
  second: number,
  result: LoginResult["result"],
  srcPort: number | null = null,
  username: string | null = "sara",
): LoginResult {
  return { timeMs: second * SECOND, result, srcPort, username };
}

describe("summarizeLogins", () => {
  it("counts a wrong password for an unknown user once, whatever order the lines arrive in", () => {
    const lines = [login(1, "failed", 5001), login(0, "unknown_user", 5001)];
    expect(summarizeLogins(lines).loginAttempts).toBe(1);
    expect(summarizeLogins([...lines].reverse()).loginAttempts).toBe(1);
  });

  it("counts an unknown user who never sent a password once per connection", () => {
    const lines = [
      login(0, "unknown_user", 5001),
      login(1, "unknown_user", 5001),
      login(2, "unknown_user", 5002),
    ];
    expect(summarizeLogins(lines).loginAttempts).toBe(2);
  });

  it("counts every failure of an app that logs no client port", () => {
    expect(summarizeLogins([login(0, "failed"), login(1, "failed")]).loginAttempts).toBe(2);
  });

  it("measures the longest run of failures and restarts it after a success", () => {
    const lines = [
      login(0, "failed"),
      login(60, "failed"),
      login(70, "success"),
      login(80, "failed"),
      login(110, "failed"),
    ];
    expect(summarizeLogins(lines).loginFailureStreakMinutes).toBe(1);
  });

  it("finds the busiest minute, attempts too fast for a person, and the usernames tried", () => {
    const lines = [
      login(0, "failed", 1, "root"),
      login(1, "failed", 2, "admin"),
      login(3, "failed", 3, "root"),
      login(120, "failed", 4, "root"),
    ];
    expect(summarizeLogins(lines)).toEqual({
      loginAttempts: 4,
      loginAttemptsPeakPerMinute: 3,
      fastLoginAttempts: 1,
      loginAttemptUsernames: 2,
      loginFailureStreakMinutes: 2,
    });
  });

  it("is all zeros without failed logins", () => {
    expect(Object.values(summarizeLogins([login(0, "success")]))).toEqual([0, 0, 0, 0, 0]);
  });
});
