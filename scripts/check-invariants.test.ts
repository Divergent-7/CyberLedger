import { describe, expect, it } from "bun:test";

import { checkRepoInvariants, checkSourceContent } from "./check-invariants.js";

describe("check-invariants", () => {
  it("passes on the current repository tree", () => {
    expect(checkRepoInvariants(process.cwd())).toEqual([]);
  });

  it("catches past mistakes from commits c149dbb and a48efd5~1", () => {
    const concreteInjectSnippet = `
      constructor(
        @Inject(NeonJwksVerifier) private readonly tokenVerifier: TokenVerifier,
      ) {}
      const UuidSchema = z.string().uuid();
    `;
    const guardViolations = checkSourceContent(
      "src/apps/api/src/auth/neon-auth.guard.ts",
      concreteInjectSnippet,
    );
    expect(guardViolations.map((v) => v.rule)).toEqual([
      "no-concrete-inject",
      "no-duplicate-uuid-schema",
    ]);

    const redisTlsSnippet = `
      if (parsed.protocol === "rediss:") {
        options.tls = { servername: parsed.hostname };
      }
    `;
    expect(
      checkSourceContent("src/apps/api/src/redis/redis.service.ts", redisTlsSnippet).map(
        (v) => v.rule,
      ),
    ).toEqual(["no-manual-redis-tls-servername"]);

    const testSleepSnippet = "await Bun.sleep(10);";
    expect(
      checkSourceContent("src/apps/api/src/auth/api-key.guard.test.ts", testSleepSnippet).map(
        (v) => v.rule,
      ),
    ).toEqual(["no-sleep-in-tests"]);

    const googleFontSnippet = 'import { Geist, Geist_Mono } from "next/font/google";';
    expect(
      checkSourceContent("src/apps/www/src/app/layout.tsx", googleFontSnippet).map((v) => v.rule),
    ).toEqual(["no-google-fonts-in-www"]);
  });

  it("honors non-expired exceptions with reason and approver and rejects expired ones", () => {
    const withValidException =
      "await Bun.sleep(10); // invariant-ignore no-sleep-in-tests: temporary repro (expires 2027-01-01, approved: mohamed)";
    expect(
      checkSourceContent("src/apps/api/src/foo.test.ts", withValidException, "2026-12-03"),
    ).toEqual([]);

    const withExpiredException =
      "await Bun.sleep(10); // invariant-ignore no-sleep-in-tests: old exception (expires 2026-11-01, approved: mohamed)";
    expect(
      checkSourceContent("src/apps/api/src/foo.test.ts", withExpiredException, "2026-12-03"),
    ).toHaveLength(1);
  });
});
