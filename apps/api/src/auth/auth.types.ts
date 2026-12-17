import type { PersonalTokenScope } from "@cyberledger/contracts";

import type { ApiKeyPrefix } from "./api-key.crypto.js";

/** How the caller authenticated: a Neon Auth session JWT or a personal access token. */
export type AuthCredential =
  | { readonly kind: "session" }
  | {
      readonly kind: "personal_token";
      readonly tokenId: string;
      readonly scope: PersonalTokenScope;
      readonly expiresAt: Date | null;
    };

export type OrgRole = "owner" | "admin" | "member" | (string & {});

export interface VerifiedUserAuth {
  readonly userId: string;
  readonly email: string | null;
  readonly organizationId: string;
  readonly role: OrgRole;
  /** Set by NeonAuthGuard; absent means a Neon Auth session. */
  readonly credential?: AuthCredential;
}

export interface VerifiedApiKeyAuth {
  readonly keyId: string;
  readonly organizationId: string;
  readonly keyPrefix: ApiKeyPrefix;
}

export interface AuthenticatedRequest {
  method?: string;
  headers?: Record<string, string | string[] | undefined>;
  cyberledgerUser?: VerifiedUserAuth;
  cyberledgerApiKey?: VerifiedApiKeyAuth;
}

export function extractSingleHeader(
  headers: AuthenticatedRequest["headers"],
  headerName: string,
): string | null {
  const value = headers?.[headerName.toLowerCase()];

  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  if (Array.isArray(value) && value.length === 1 && typeof value[0] === "string") {
    const trimmed = value[0].trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  return null;
}
