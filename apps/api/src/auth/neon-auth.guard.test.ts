import { afterEach, beforeAll, describe, expect, it } from "bun:test";

import {
  BadRequestException,
  type ExecutionContext,
  ForbiddenException,
  InternalServerErrorException,
  ServiceUnavailableException,
  UnauthorizedException,
} from "@nestjs/common";
import { createLocalJWKSet, errors as joseErrors, exportJWK, generateKeyPair, SignJWT } from "jose";

import type { DatabaseService } from "../database/database.service.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { PersonalTokensService } from "../personal-tokens/personal-tokens.service.js";
import { generatePersonalToken } from "./api-key.crypto.js";
import type { AuthenticatedRequest } from "./auth.types.js";
import { NeonAuthGuard } from "./neon-auth.guard.js";
import {
  AuthConfigurationError,
  deriveNeonIssuers,
  NeonJwksVerifier,
} from "./neon-jwks.verifier.js";
import { type OrgMembership, OrgMembershipService } from "./org-membership.service.js";

const NEON_BASE_URL = "https://ep-test-123.neonauth.us-east-1.aws.neon.tech/neondb/auth";
const NEON_ORIGIN = "https://ep-test-123.neonauth.us-east-1.aws.neon.tech";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_A = "22222222-2222-4222-8222-222222222222";
const ORG_B = "33333333-3333-4333-8333-333333333333";
const OTHER_ORG = "44444444-4444-4444-8444-444444444444";

const NO_TOKENS = new PersonalTokensService(createTestDatabaseService(() => []));

function createHttpContext(request: AuthenticatedRequest): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => request,
    }),
  } as unknown as ExecutionContext;
}

function createMembershipService(rows: OrgMembership[]): OrgMembershipService {
  return {
    findMembership: (_userId: string, organizationId: string) =>
      Promise.resolve(rows.find((row) => row.organizationId === organizationId) ?? null),
    listMemberships: () => Promise.resolve([...rows]),
  } as unknown as OrgMembershipService;
}

describe("NeonAuthGuard", () => {
  let privateKey: CryptoKey;
  let roguePrivateKey: CryptoKey;
  let verifier: NeonJwksVerifier;

  beforeAll(async () => {
    const primary = await generateKeyPair("EdDSA");
    const rogue = await generateKeyPair("EdDSA");
    privateKey = primary.privateKey;
    roguePrivateKey = rogue.privateKey;

    const publicJwk = await exportJWK(primary.publicKey);
    publicJwk.kid = "neon-test-kid";
    publicJwk.alg = "EdDSA";

    const jwks = createLocalJWKSet({ keys: [publicJwk] });
    verifier = NeonJwksVerifier.fromKeySet(jwks, deriveNeonIssuers(NEON_BASE_URL));
  });

  async function signToken(
    options: {
      sub?: string;
      email?: string;
      issuer?: string;
      activeOrganizationId?: string;
      expiresIn?: string;
      key?: CryptoKey;
    } = {},
  ): Promise<string> {
    const payload: Record<string, unknown> = {};
    if (options.email !== undefined) {
      payload.email = options.email;
    }
    if (options.activeOrganizationId !== undefined) {
      payload.activeOrganizationId = options.activeOrganizationId;
    }

    const jwt = new SignJWT(payload)
      .setProtectedHeader({ alg: "EdDSA", kid: "neon-test-kid" })
      .setIssuer(options.issuer ?? NEON_ORIGIN)
      .setIssuedAt()
      .setExpirationTime(options.expiresIn ?? "5m");

    if (options.sub !== undefined) {
      jwt.setSubject(options.sub);
    } else {
      jwt.setSubject(USER_ID);
    }

    return jwt.sign(options.key ?? privateKey);
  }

  it("derives both origin and base-path issuers from NEON_AUTH_BASE_URL", () => {
    expect(deriveNeonIssuers(`${NEON_BASE_URL}/`)).toEqual([NEON_ORIGIN, NEON_BASE_URL]);
    expect(deriveNeonIssuers(NEON_ORIGIN)).toEqual([NEON_ORIGIN]);
  });

  it("authenticates a valid Ed25519 JWT with x-organization-id header", async () => {
    const token = await signToken({ email: "alice@example.com", issuer: NEON_ORIGIN });
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([
        { organizationId: ORG_A, role: "owner" },
        { organizationId: ORG_B, role: "member" },
      ]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: {
        authorization: `Bearer ${token}`,
        "x-organization-id": ORG_A,
      },
    };

    const allowed = await guard.canActivate(createHttpContext(request));

    expect(allowed).toBe(true);
    expect(request.cyberledgerUser).toEqual({
      userId: USER_ID,
      email: "alice@example.com",
      organizationId: ORG_A,
      role: "owner",
      credential: { kind: "session" },
    });
  });

  it("accepts tokens issued with the full Neon base URL and resolves JWT org claim", async () => {
    const token = await signToken({
      email: "bob@example.com",
      issuer: NEON_BASE_URL,
      activeOrganizationId: ORG_B,
    });
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([
        { organizationId: ORG_A, role: "owner" },
        { organizationId: ORG_B, role: "admin" },
      ]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: { authorization: `Bearer ${token}` },
    };

    const allowed = await guard.canActivate(createHttpContext(request));

    expect(allowed).toBe(true);
    expect(request.cyberledgerUser).toEqual({
      userId: USER_ID,
      email: "bob@example.com",
      organizationId: ORG_B,
      role: "admin",
      credential: { kind: "session" },
    });
  });

  it("falls back to single organization membership when header and JWT org claim are absent", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "member" }]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: { authorization: `Bearer ${token}` },
    };

    const allowed = await guard.canActivate(createHttpContext(request));

    expect(allowed).toBe(true);
    expect(request.cyberledgerUser).toEqual({
      userId: USER_ID,
      email: null,
      organizationId: ORG_A,
      role: "member",
      credential: { kind: "session" },
    });
  });

  it("throws 403 when a multi-org user omits x-organization-id and JWT has no org claim", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([
        { organizationId: ORG_A, role: "owner" },
        { organizationId: ORG_B, role: "member" },
      ]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: { authorization: `Bearer ${token}` },
    };

    await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it("throws 403 when a user has no organization memberships", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(verifier, createMembershipService([]), NO_TOKENS);
    const request: AuthenticatedRequest = {
      headers: { authorization: `Bearer ${token}` },
    };

    await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it("throws 403 when x-organization-id targets an org the user does not belong to", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: {
        authorization: `Bearer ${token}`,
        "x-organization-id": OTHER_ORG,
      },
    };

    await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it("throws 400 when x-organization-id is not a valid UUID", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
      NO_TOKENS,
    );
    const request: AuthenticatedRequest = {
      headers: {
        authorization: `Bearer ${token}`,
        "x-organization-id": "not-a-uuid",
      },
    };

    await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });

  it("throws 401 when Authorization header is missing or malformed", async () => {
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
      NO_TOKENS,
    );

    await expect(guard.canActivate(createHttpContext({ headers: {} }))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );

    await expect(
      guard.canActivate(createHttpContext({ headers: { authorization: "Basic abc123" } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it("throws 401 for expired tokens, bad signatures, wrong issuers, and non-UUID subjects", async () => {
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
      NO_TOKENS,
    );

    const expired = await signToken({ expiresIn: "-1m" });
    const badSig = await signToken({ key: roguePrivateKey });
    const badIssuer = await signToken({ issuer: "https://evil.example.com" });
    const nonUuidSub = await signToken({ sub: "user_123" });

    for (const token of [expired, badSig, badIssuer, nonUuidSub]) {
      const request: AuthenticatedRequest = {
        headers: { authorization: `Bearer ${token}` },
      };
      await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    }
  });

  it("throws 500 instead of 401 when auth verifier configuration is missing", async () => {
    const origJwks = process.env.NEON_AUTH_JWKS_URL;
    const origBase = process.env.NEON_AUTH_BASE_URL;
    try {
      process.env.NEON_AUTH_JWKS_URL = "   ";
      process.env.NEON_AUTH_BASE_URL = NEON_BASE_URL;

      const guard = new NeonAuthGuard(
        new NeonJwksVerifier(),
        createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
        NO_TOKENS,
      );

      await expect(
        guard.canActivate(
          createHttpContext({ headers: { authorization: "Bearer some.jwt.token" } }),
        ),
      ).rejects.toBeInstanceOf(InternalServerErrorException);
    } finally {
      if (origJwks === undefined) delete process.env.NEON_AUTH_JWKS_URL;
      else process.env.NEON_AUTH_JWKS_URL = origJwks;
      if (origBase === undefined) delete process.env.NEON_AUTH_BASE_URL;
      else process.env.NEON_AUTH_BASE_URL = origBase;
    }
  });

  it("throws 503 instead of 401 when JWKS fetch times out or fails over the network", async () => {
    const memberships = createMembershipService([{ organizationId: ORG_A, role: "owner" }]);
    const request: AuthenticatedRequest = {
      headers: { authorization: "Bearer some.jwt.token" },
    };

    const timeoutGuard = new NeonAuthGuard(
      {
        verify: () => Promise.reject(new joseErrors.JWKSTimeout()),
      } as unknown as NeonJwksVerifier,
      memberships,
      NO_TOKENS,
    );
    await expect(timeoutGuard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );

    const networkGuard = new NeonAuthGuard(
      {
        verify: () => Promise.reject(new TypeError("fetch failed")),
      } as unknown as NeonJwksVerifier,
      memberships,
      NO_TOKENS,
    );
    await expect(networkGuard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });
});

describe.serial("NeonJwksVerifier config validation", () => {
  const origJwks = process.env.NEON_AUTH_JWKS_URL;
  const origBase = process.env.NEON_AUTH_BASE_URL;

  afterEach(() => {
    if (origJwks === undefined) delete process.env.NEON_AUTH_JWKS_URL;
    else process.env.NEON_AUTH_JWKS_URL = origJwks;
    if (origBase === undefined) delete process.env.NEON_AUTH_BASE_URL;
    else process.env.NEON_AUTH_BASE_URL = origBase;
  });

  it("fails fast in constructor when NEON_AUTH_JWKS_URL or NEON_AUTH_BASE_URL is malformed", () => {
    expect(() => deriveNeonIssuers("not-a-url")).toThrow(AuthConfigurationError);

    process.env.NEON_AUTH_JWKS_URL = "not-a-url";
    process.env.NEON_AUTH_BASE_URL = NEON_BASE_URL;
    expect(() => new NeonJwksVerifier()).toThrow(AuthConfigurationError);
  });

  it("throws AuthConfigurationError when NEON_AUTH_JWKS_URL is missing", async () => {
    process.env.NEON_AUTH_JWKS_URL = "   ";
    process.env.NEON_AUTH_BASE_URL = NEON_BASE_URL;
    const realVerifier = new NeonJwksVerifier();

    await expect(realVerifier.verify("header.payload.sig")).rejects.toBeInstanceOf(
      AuthConfigurationError,
    );
  });
});

describe("OrgMembershipService", () => {
  it("maps findMembership and listMemberships rows from neon_auth.member", async () => {
    const executed: unknown[] = [];
    const database = {
      db: {
        execute: (query: unknown) => {
          executed.push(query);
          if (executed.length === 1) {
            return Promise.resolve([{ organization_id: ORG_A, role: "owner" }]);
          }
          if (executed.length === 2) {
            return Promise.resolve([]);
          }
          return Promise.resolve([
            { organization_id: ORG_A, role: "owner" },
            { organization_id: ORG_B, role: "member" },
          ]);
        },
      },
    } as unknown as DatabaseService;

    const service = new OrgMembershipService(database);
    expect(await service.findMembership(USER_ID, ORG_A)).toEqual({
      organizationId: ORG_A,
      role: "owner",
    });
    expect(await service.findMembership(USER_ID, OTHER_ORG)).toBeNull();
    expect(await service.listMemberships(USER_ID)).toEqual([
      { organizationId: ORG_A, role: "owner" },
      { organizationId: ORG_B, role: "member" },
    ]);
  });
});

describe("NeonAuthGuard with personal access tokens", () => {
  const TOKEN_ID = "00000000-0000-4000-8000-0000000000aa";
  const verifier = NeonJwksVerifier.fromKeySet(
    createLocalJWKSet({ keys: [] }),
    deriveNeonIssuers(NEON_BASE_URL),
  );

  /** Answers the guard's single authenticate UPDATE with the token row matching the hash. */
  function tokensWith(rows: Record<string, { scope: "read" | "write"; orgId: string }>) {
    const lookups: string[] = [];
    const service = new PersonalTokensService(
      createTestDatabaseService((text, values) => {
        if (!text.includes('set "last_used_at" = NOW()')) {
          return [];
        }
        const hash = String(values[0]);
        lookups.push(hash);
        const row = rows[hash];
        return row ? [[TOKEN_ID, USER_ID, row.orgId, row.scope, null]] : [];
      }),
    );
    return { service, lookups };
  }

  async function activate(
    guard: NeonAuthGuard,
    token: string,
    method: string,
    extraHeaders: Record<string, string> = {},
  ): Promise<AuthenticatedRequest> {
    const request: AuthenticatedRequest = {
      method,
      headers: { authorization: `Bearer ${token}`, ...extraHeaders },
    };
    await guard.canActivate(createHttpContext(request));
    return request;
  }

  const readToken = generatePersonalToken();
  const writeToken = generatePersonalToken();
  const { service, lookups } = tokensWith({
    [readToken.tokenHash]: { scope: "read", orgId: ORG_A },
    [writeToken.tokenHash]: { scope: "write", orgId: ORG_A },
  });
  const guard = new NeonAuthGuard(
    verifier,
    createMembershipService([{ organizationId: ORG_A, role: "admin" }]),
    service,
  );

  it("resolves the token owner's user and organization context", async () => {
    const request = await activate(guard, readToken.rawToken, "GET");
    expect(request.cyberledgerUser).toEqual({
      userId: USER_ID,
      email: null,
      organizationId: ORG_A,
      role: "admin",
      credential: { kind: "personal_token", tokenId: TOKEN_ID, scope: "read", expiresAt: null },
    });
    expect(lookups).toContain(readToken.tokenHash);
  });

  it("rejects read-scoped tokens on every non-GET method", async () => {
    expect((await activate(guard, readToken.rawToken, "HEAD")).cyberledgerUser).toBeDefined();
    for (const method of ["POST", "PATCH", "PUT", "DELETE"]) {
      await expect(activate(guard, readToken.rawToken, method)).rejects.toBeInstanceOf(
        ForbiddenException,
      );
    }
  });

  it("allows write-scoped tokens on mutating methods", async () => {
    for (const method of ["GET", "POST", "PATCH", "DELETE"]) {
      const request = await activate(guard, writeToken.rawToken, method);
      expect(request.cyberledgerUser?.organizationId).toBe(ORG_A);
    }
  });

  it("rejects unknown, revoked, or malformed tokens with 401 without trusting the input", async () => {
    const unknown = generatePersonalToken();
    await expect(activate(guard, unknown.rawToken, "GET")).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    const before = lookups.length;
    await expect(activate(guard, "clp_not-a-token", "GET")).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(lookups.length).toBe(before);
  });

  it("rejects a mismatched x-organization-id and owners who left the organization", async () => {
    await expect(
      activate(guard, writeToken.rawToken, "GET", { "x-organization-id": ORG_B }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    const request = await activate(guard, writeToken.rawToken, "GET", {
      "x-organization-id": ORG_A,
    });
    expect(request.cyberledgerUser?.organizationId).toBe(ORG_A);

    const formerMember = new NeonAuthGuard(verifier, createMembershipService([]), service);
    await expect(activate(formerMember, writeToken.rawToken, "GET")).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it("leaves session JWTs on every method untouched by token scope checks", async () => {
    await expect(activate(guard, "not-a-jwt", "POST")).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });
});
