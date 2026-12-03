import { Injectable } from "@nestjs/common";
import { createRemoteJWKSet, type JWTPayload, jwtVerify, type JWTVerifyGetKey } from "jose";

import { UuidSchema } from "../common/validation.js";
import { loadMonorepoEnv } from "../database/env.js";

export interface VerifiedJwtClaims {
  readonly userId: string;
  readonly email: string | null;
  readonly organizationId: string | null;
}

export class AuthConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthConfigurationError";
  }
}

export class InvalidJwtClaimsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidJwtClaimsError";
  }
}

export interface TokenVerifier {
  verify(token: string): Promise<VerifiedJwtClaims>;
}

export function deriveNeonIssuers(baseUrl: string): string[] {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(normalizedBase);
  } catch {
    throw new AuthConfigurationError("NEON_AUTH_BASE_URL must be a valid http:// or https:// URL.");
  }
  const origin = parsed.origin;
  return origin === normalizedBase ? [origin] : [origin, normalizedBase];
}

export function extractVerifiedJwtClaims(payload: JWTPayload): VerifiedJwtClaims {
  const parsedSub = UuidSchema.safeParse(payload.sub);
  if (!parsedSub.success) {
    throw new InvalidJwtClaimsError("JWT subject (sub) must be a valid UUID");
  }

  const rawEmail = payload.email;
  const email = typeof rawEmail === "string" && rawEmail.trim().length > 0 ? rawEmail.trim() : null;

  const orgCandidate = payload.activeOrganizationId ?? payload.organizationId ?? payload.org_id;
  const parsedOrg = UuidSchema.safeParse(orgCandidate);
  const organizationId = parsedOrg.success ? parsedOrg.data : null;

  return {
    userId: parsedSub.data,
    email,
    organizationId,
  };
}

export function createJwtVerifier(
  keySet: JWTVerifyGetKey,
  expectedIssuers: readonly string[],
): TokenVerifier {
  const issuers = [...expectedIssuers];

  return {
    async verify(token: string): Promise<VerifiedJwtClaims> {
      const { payload } = await jwtVerify(token, keySet, {
        issuer: issuers,
      });
      return extractVerifiedJwtClaims(payload);
    },
  };
}

@Injectable()
export class NeonJwksVerifier implements TokenVerifier {
  private verifier: TokenVerifier | null = null;

  constructor() {
    loadMonorepoEnv("NEON_AUTH_JWKS_URL");
    loadMonorepoEnv("NEON_AUTH_BASE_URL");
  }

  async verify(token: string): Promise<VerifiedJwtClaims> {
    return this.getVerifier().verify(token);
  }

  private getVerifier(): TokenVerifier {
    if (this.verifier) {
      return this.verifier;
    }

    const jwksUrl = process.env.NEON_AUTH_JWKS_URL?.trim();
    const baseUrl = process.env.NEON_AUTH_BASE_URL?.trim();

    if (!jwksUrl || !baseUrl) {
      throw new AuthConfigurationError(
        "NEON_AUTH_JWKS_URL and NEON_AUTH_BASE_URL must be configured to verify Neon Auth JWTs.",
      );
    }

    let parsedJwksUrl: URL;
    try {
      parsedJwksUrl = new URL(jwksUrl);
    } catch {
      throw new AuthConfigurationError(
        "NEON_AUTH_JWKS_URL must be a valid http:// or https:// URL.",
      );
    }

    const remoteJwks = createRemoteJWKSet(parsedJwksUrl);
    const issuers = deriveNeonIssuers(baseUrl);
    this.verifier = createJwtVerifier(remoteJwks, issuers);
    return this.verifier;
  }
}
