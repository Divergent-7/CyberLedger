import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";

import { BadRequestException, NotFoundException } from "@nestjs/common";

import {
  generatePersonalToken,
  hashPersonalToken,
  looksLikePersonalToken,
  parseRawPersonalToken,
} from "../auth/api-key.crypto.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { OrgMembershipService } from "../auth/org-membership.service.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { PersonalTokensController, WhoamiController } from "./personal-tokens.controller.js";
import { PersonalTokensService, resolveTokenExpiry } from "./personal-tokens.service.js";

const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_ID = "22222222-2222-4222-8222-222222222222";
const TOKEN_ID = "00000000-0000-4000-8000-000000000001";
const CREATED_AT = new Date(Date.UTC(2026, 11, 17, 12, 0, 0));

const SESSION_AUTH: VerifiedUserAuth = {
  userId: USER_ID,
  email: "dev@example.com",
  organizationId: ORG_ID,
  role: "member",
  credential: { kind: "session" },
};

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

/** Records the SQL Drizzle emits and answers RETURNING clauses with a fixed row. */
function createHarness(options: { returnRows?: boolean } = {}) {
  const queries: RecordedQuery[] = [];
  const database = createTestDatabaseService((text, values) => {
    queries.push({ text, values });
    if (options.returnRows === false) {
      return [];
    }
    if (text.startsWith("insert into ")) {
      // values: user_id, organization_id, name, scope, token_prefix, token_hash, expires_at
      return [
        [
          TOKEN_ID,
          values[0],
          values[1],
          values[2],
          values[3],
          values[4],
          null,
          values[6],
          null,
          CREATED_AT,
        ],
      ];
    }
    if (text.startsWith("select ")) {
      return [
        [
          TOKEN_ID,
          USER_ID,
          ORG_ID,
          "laptop",
          "write",
          "clp_0123456789ab",
          null,
          null,
          null,
          CREATED_AT,
        ],
      ];
    }
    if (text.includes('set "revoked_at"')) {
      return [
        [
          TOKEN_ID,
          USER_ID,
          ORG_ID,
          "laptop",
          "write",
          "clp_0123456789ab",
          null,
          null,
          CREATED_AT,
          CREATED_AT,
        ],
      ];
    }
    if (text.includes('set "last_used_at"')) {
      return [[TOKEN_ID, USER_ID, ORG_ID, "read", null]];
    }
    return [];
  });
  return { service: new PersonalTokensService(database), queries };
}

describe("personal token crypto", () => {
  it("generates clp_ tokens with a 16-char prefix and a SHA-256 hash", () => {
    const generated = generatePersonalToken();
    expect(generated.rawToken).toMatch(/^clp_[0-9a-f]{64}$/);
    expect(generated.tokenPrefix).toBe(generated.rawToken.slice(0, 16));
    expect<string>(generated.tokenHash).toBe(
      createHash("sha256").update(generated.rawToken, "utf8").digest("hex"),
    );
    expect(generatePersonalToken().rawToken).not.toBe(generated.rawToken);
  });

  it("distinguishes personal tokens from JWTs and rejects malformed ones", () => {
    expect(looksLikePersonalToken("clp_abc")).toBe(true);
    expect(looksLikePersonalToken("eyJhbGciOiJFZERTQSJ9.e30.sig")).toBe(false);
    expect(parseRawPersonalToken("clp_abc")).toBeNull();
    expect(parseRawPersonalToken(`clp_${"A".repeat(64)}`)).toBeNull();
    expect(parseRawPersonalToken(`cl_live_${"a".repeat(64)}`)).toBeNull();
    expect(parseRawPersonalToken(`clp_${"a".repeat(64)}`)).not.toBeNull();
  });
});

describe("resolveTokenExpiry", () => {
  const now = Date.UTC(2026, 11, 17);

  it("uses the requested lifetime for session-created tokens", () => {
    expect(resolveTokenExpiry(SESSION_AUTH, null, now)).toBeNull();
    expect(resolveTokenExpiry(SESSION_AUTH, 30, now)?.toISOString()).toBe(
      new Date(now + 30 * 86_400_000).toISOString(),
    );
  });

  it("never lets a token minted by an expiring token outlive it", () => {
    const parentExpiry = new Date(now + 7 * 86_400_000);
    const viaToken: VerifiedUserAuth = {
      ...SESSION_AUTH,
      credential: {
        kind: "personal_token",
        tokenId: TOKEN_ID,
        scope: "write",
        expiresAt: parentExpiry,
      },
    };
    expect(resolveTokenExpiry(viaToken, null, now)).toEqual(parentExpiry);
    expect(resolveTokenExpiry(viaToken, 90, now)).toEqual(parentExpiry);
    expect(resolveTokenExpiry(viaToken, 1, now)?.toISOString()).toBe(
      new Date(now + 86_400_000).toISOString(),
    );
  });
});

describe("PersonalTokensService & PersonalTokensController", () => {
  it("stores only the hash, returns the raw token once, and never selects token_hash", async () => {
    const { service, queries } = createHarness();
    const controller = new PersonalTokensController(service);

    const created = await controller.create(SESSION_AUTH, {
      name: "  laptop  ",
      scope: "read",
      expires_in_days: 30,
    });

    expect(created.token).toMatch(/^clp_[0-9a-f]{64}$/);
    expect(created.name).toBe("laptop");
    expect(created.scope).toBe("read");
    expect(created.userId).toBe(USER_ID);
    expect(created.organizationId).toBe(ORG_ID);
    expect(created.tokenPrefix).toBe(created.token.slice(0, 16));
    expect(created.expiresAt).toBeInstanceOf(Date);
    expect("tokenHash" in created).toBe(false);

    const insert = queries[0];
    const raw = parseRawPersonalToken(created.token);
    expect(raw).not.toBeNull();
    if (!raw) return;
    expect(insert?.values[5]).toBe(hashPersonalToken(raw));
    expect(insert?.values).not.toContain(created.token);
    expect(insert?.text.split("returning")[1]).not.toContain("token_hash");
  });

  it("lists only the caller's tokens in the current organization", async () => {
    const { service, queries } = createHarness();
    const response = await new PersonalTokensController(service).list(SESSION_AUTH);

    expect(queries[0]?.text).toContain('"personal_access_tokens"."user_id" = $1');
    expect(queries[0]?.text).toContain('"personal_access_tokens"."organization_id" = $2');
    expect(queries[0]?.text).toContain('order by "personal_access_tokens"."created_at" desc');
    expect(queries[0]?.text).not.toContain("token_hash");
    expect(queries[0]?.values).toEqual([USER_ID, ORG_ID]);
    expect(response.tokens).toHaveLength(1);
  });

  it("revokes idempotently in one statement scoped to the owner, 404 otherwise", async () => {
    const { service, queries } = createHarness();
    const revoked = await new PersonalTokensController(service).revoke(SESSION_AUTH, TOKEN_ID);

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toContain('COALESCE("personal_access_tokens"."revoked_at", NOW())');
    expect(queries[0]?.values).toEqual([TOKEN_ID, USER_ID, ORG_ID]);
    expect(revoked.revokedAt).toBeInstanceOf(Date);

    const missing = createHarness({ returnRows: false });
    await expect(
      new PersonalTokensController(missing.service).revoke(SESSION_AUTH, TOKEN_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it("authenticates only unrevoked, unexpired tokens and stamps last_used_at atomically", async () => {
    const { service, queries } = createHarness();
    const raw = generatePersonalToken();
    const record = await service.authenticate(raw.tokenHash);

    expect(queries).toHaveLength(1);
    const text = queries[0]?.text ?? "";
    expect(text).toStartWith('update "personal_access_tokens" set "last_used_at" = NOW()');
    expect(text).toContain('"personal_access_tokens"."revoked_at" is null');
    expect(text).toContain(
      '("personal_access_tokens"."expires_at" is null or "personal_access_tokens"."expires_at" > NOW())',
    );
    expect(queries[0]?.values).toEqual([raw.tokenHash]);
    expect(record).toEqual({
      id: TOKEN_ID,
      userId: USER_ID,
      organizationId: ORG_ID,
      scope: "read",
      expiresAt: null,
    });

    const none = createHarness({ returnRows: false });
    expect(await none.service.authenticate(raw.tokenHash)).toBeNull();
  });

  it("validates create payloads and path ids at the controller boundary", async () => {
    const controller = new PersonalTokensController(createHarness().service);
    const bad = [
      { name: "x", scope: "admin" },
      { name: "", scope: "read" },
      { name: "x" },
      { name: "x", scope: "read", expires_in_days: 0 },
      { name: "x", scope: "read", expires_in_days: 366 },
      { name: "x", scope: "read", organization_id: ORG_ID },
    ];
    for (const body of bad) {
      await expect(controller.create(SESSION_AUTH, body)).rejects.toBeInstanceOf(
        BadRequestException,
      );
    }
    await expect(controller.revoke(SESSION_AUTH, "nope")).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });
});

describe("WhoamiController", () => {
  it("reports the token credential and looks up email and organization name", async () => {
    const memberships = {
      findUserEmail: () => Promise.resolve("dev@example.com"),
      listUserOrganizations: () =>
        Promise.resolve([{ id: ORG_ID, name: "Acme", slug: "acme", role: "member" }]),
    } as unknown as OrgMembershipService;
    const expiresAt = new Date(Date.UTC(2027, 0, 1));

    const result = await new WhoamiController(memberships).whoami({
      ...SESSION_AUTH,
      email: null,
      credential: { kind: "personal_token", tokenId: TOKEN_ID, scope: "write", expiresAt },
    });

    expect(result).toEqual({
      userId: USER_ID,
      email: "dev@example.com",
      organizationId: ORG_ID,
      organizationName: "Acme",
      role: "member",
      credential: {
        kind: "personal_token",
        tokenId: TOKEN_ID,
        scope: "write",
        expiresAt: expiresAt.toISOString(),
      },
    });
  });
});
