import { beforeAll, describe, expect, it } from "bun:test";

import {
  BadRequestException,
  type ExecutionContext,
  ForbiddenException,
  InternalServerErrorException,
  UnauthorizedException,
} from "@nestjs/common";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";

import type { AuthenticatedRequest } from "./auth.types.js";
import { NeonAuthGuard } from "./neon-auth.guard.js";
import {
  AuthConfigurationError,
  deriveNeonIssuers,
  NeonJwksVerifier,
} from "./neon-jwks.verifier.js";
import type { OrgMembership, OrgMembershipService } from "./org-membership.service.js";

const NEON_BASE_URL = "https://ep-test-123.neonauth.us-east-1.aws.neon.tech/neondb/auth";
const NEON_ORIGIN = "https://ep-test-123.neonauth.us-east-1.aws.neon.tech";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_A = "22222222-2222-4222-8222-222222222222";
const ORG_B = "33333333-3333-4333-8333-333333333333";
const OTHER_ORG = "44444444-4444-4444-8444-444444444444";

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
    });
  });

  it("falls back to single organization membership when header and JWT org claim are absent", async () => {
    const token = await signToken();
    const guard = new NeonAuthGuard(
      verifier,
      createMembershipService([{ organizationId: ORG_A, role: "member" }]),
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
    const guard = new NeonAuthGuard(verifier, createMembershipService([]));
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
    const misconfiguredVerifier = {
      verify: () => Promise.reject(new AuthConfigurationError("NEON_AUTH_JWKS_URL missing")),
    } as unknown as NeonJwksVerifier;
    const guard = new NeonAuthGuard(
      misconfiguredVerifier,
      createMembershipService([{ organizationId: ORG_A, role: "owner" }]),
    );

    const request: AuthenticatedRequest = {
      headers: { authorization: "Bearer some.jwt.token" },
    };

    await expect(guard.canActivate(createHttpContext(request))).rejects.toBeInstanceOf(
      InternalServerErrorException,
    );
  });
});
