import { Injectable } from "@nestjs/common";
import { createRemoteJWKSet, type JWTPayload, jwtVerify, type JWTVerifyGetKey } from "jose";

import { UuidSchema } from "../common/validation.js";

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

function parseJwksUrl(jwksUrl: string): URL {
  try {
    return new URL(jwksUrl);
  } catch {
    throw new AuthConfigurationError("NEON_AUTH_JWKS_URL must be a valid http:// or https:// URL.");
  }
}

@Injectable()
export class NeonJwksVerifier {
  private keySet: JWTVerifyGetKey | null = null;
  private issuers: string[] | null = null;

  constructor() {
    const jwksUrl = process.env.NEON_AUTH_JWKS_URL?.trim();
    const baseUrl = process.env.NEON_AUTH_BASE_URL?.trim();

    if (jwksUrl && baseUrl) {
      this.keySet = createRemoteJWKSet(parseJwksUrl(jwksUrl));
      this.issuers = deriveNeonIssuers(baseUrl);
    } else if (jwksUrl) {
      parseJwksUrl(jwksUrl);
    } else if (baseUrl) {
      deriveNeonIssuers(baseUrl);
    }
  }

  static fromKeySet(keySet: JWTVerifyGetKey, expectedIssuers: readonly string[]): NeonJwksVerifier {
    const verifier = Object.create(NeonJwksVerifier.prototype) as NeonJwksVerifier;
    verifier.keySet = keySet;
    verifier.issuers = [...expectedIssuers];
    return verifier;
  }

  async verify(token: string): Promise<VerifiedJwtClaims> {
    if (!this.keySet || !this.issuers) {
      throw new AuthConfigurationError(
        "NEON_AUTH_JWKS_URL and NEON_AUTH_BASE_URL must be configured to verify Neon Auth JWTs.",
      );
    }

    const { payload } = await jwtVerify(token, this.keySet, { issuer: this.issuers });
    return extractVerifiedJwtClaims(payload);
  }
}
