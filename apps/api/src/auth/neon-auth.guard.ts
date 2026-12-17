import {
  BadRequestException,
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  Logger,
  ServiceUnavailableException,
  UnauthorizedException,
} from "@nestjs/common";
import { errors as joseErrors } from "jose";

import { UuidSchema } from "../common/validation.js";
import { PersonalTokensService } from "../personal-tokens/personal-tokens.service.js";
import {
  hashPersonalToken,
  looksLikePersonalToken,
  parseRawPersonalToken,
} from "./api-key.crypto.js";
import {
  type AuthenticatedRequest,
  extractSingleHeader,
  type VerifiedUserAuth,
} from "./auth.types.js";
import {
  AuthConfigurationError,
  InvalidJwtClaimsError,
  NeonJwksVerifier,
  type VerifiedJwtClaims,
} from "./neon-jwks.verifier.js";
import { type OrgMembership, OrgMembershipService } from "./org-membership.service.js";

const BEARER_HEADER_PATTERN = /^Bearer\s+(\S+)$/i;
const READ_ONLY_METHODS = new Set(["GET", "HEAD"]);

function extractBearerToken(authorizationHeader: string | null): string | null {
  if (!authorizationHeader) {
    return null;
  }

  const match = BEARER_HEADER_PATTERN.exec(authorizationHeader);
  return match?.[1] ?? null;
}

/**
 * Authenticates management API requests with either a Neon Auth session JWT or a personal access
 * token (`clp_...`), and resolves the same user + organization context for both. Read-scoped
 * personal tokens are rejected on any non-GET request.
 */
@Injectable()
export class NeonAuthGuard implements CanActivate {
  private readonly logger = new Logger(NeonAuthGuard.name);

  constructor(
    private readonly tokenVerifier: NeonJwksVerifier,
    private readonly memberships: OrgMembershipService,
    private readonly personalTokens: PersonalTokensService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const token = extractBearerToken(extractSingleHeader(request.headers, "authorization"));
    if (!token) {
      throw new UnauthorizedException("Missing or malformed Bearer token");
    }

    const headerOrgId = extractSingleHeader(request.headers, "x-organization-id");
    const auth = await this.verifyTokenAndOrg(token, headerOrgId);
    const method = (request.method ?? "GET").toUpperCase();
    if (
      auth.credential?.kind === "personal_token" &&
      auth.credential.scope === "read" &&
      !READ_ONLY_METHODS.has(method)
    ) {
      throw new ForbiddenException(
        "This personal access token is read-only; use a token with write scope",
      );
    }

    request.cyberledgerUser = auth;
    return true;
  }

  async verifyTokenAndOrg(token: string, headerOrgId: string | null): Promise<VerifiedUserAuth> {
    if (looksLikePersonalToken(token)) {
      return this.verifyPersonalToken(token, headerOrgId);
    }

    let claims: VerifiedJwtClaims;
    try {
      claims = await this.tokenVerifier.verify(token);
    } catch (error: unknown) {
      if (error instanceof AuthConfigurationError) {
        this.logger.error(error.message);
        throw new InternalServerErrorException("Authentication service is not configured");
      }
      if (
        error instanceof joseErrors.JWKSTimeout ||
        error instanceof joseErrors.JWKSInvalid ||
        (!(error instanceof joseErrors.JOSEError) && !(error instanceof InvalidJwtClaimsError))
      ) {
        const message = error instanceof Error ? error.message : String(error);
        this.logger.error(`JWKS verification unavailable: ${message}`);
        throw new ServiceUnavailableException("Authentication service unavailable");
      }
      throw new UnauthorizedException("Invalid or expired token");
    }

    const membership = await this.resolveMembership(headerOrgId, claims);

    return {
      userId: claims.userId,
      email: claims.email,
      organizationId: membership.organizationId,
      role: membership.role,
      credential: { kind: "session" },
    };
  }

  private async verifyPersonalToken(
    token: string,
    headerOrgId: string | null,
  ): Promise<VerifiedUserAuth> {
    const rawToken = parseRawPersonalToken(token);
    const record = rawToken
      ? await this.personalTokens.authenticate(hashPersonalToken(rawToken))
      : null;
    if (!record) {
      throw new UnauthorizedException("Invalid, expired, or revoked personal access token");
    }

    if (headerOrgId !== null && headerOrgId !== record.organizationId) {
      throw new ForbiddenException("Personal access token is bound to a different organization");
    }

    // Re-check membership on every request so removing a user from the org disables their tokens.
    const membership = await this.memberships.findMembership(record.userId, record.organizationId);
    if (!membership) {
      throw new ForbiddenException("Token owner is no longer a member of this organization");
    }

    return {
      userId: record.userId,
      email: null,
      organizationId: membership.organizationId,
      role: membership.role,
      credential: {
        kind: "personal_token",
        tokenId: record.id,
        scope: record.scope,
        expiresAt: record.expiresAt,
      },
    };
  }

  private async resolveMembership(
    headerOrgId: string | null,
    claims: VerifiedJwtClaims,
  ): Promise<OrgMembership> {
    let targetOrgId: string | null = null;

    if (headerOrgId !== null) {
      const parsedHeader = UuidSchema.safeParse(headerOrgId);
      if (!parsedHeader.success) {
        throw new BadRequestException("Invalid x-organization-id header: expected UUID");
      }
      targetOrgId = parsedHeader.data;
    } else if (claims.organizationId !== null) {
      targetOrgId = claims.organizationId;
    }

    if (targetOrgId !== null) {
      const membership = await this.memberships.findMembership(claims.userId, targetOrgId);
      if (!membership) {
        throw new ForbiddenException("User is not a member of the requested organization");
      }
      return membership;
    }

    const userMemberships = await this.memberships.listMemberships(claims.userId);
    if (userMemberships.length === 1 && userMemberships[0]) {
      return userMemberships[0];
    }

    throw new ForbiddenException("Organization context required");
  }
}
