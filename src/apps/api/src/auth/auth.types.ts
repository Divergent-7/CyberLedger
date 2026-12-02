import type { ApiKeyHash, ApiKeyPrefix } from "./api-key.crypto.js";

export type OrgRole = "owner" | "admin" | "member" | (string & {});

export interface VerifiedUserAuth {
  readonly userId: string;
  readonly email: string | null;
  readonly organizationId: string;
  readonly role: OrgRole;
}

export interface VerifiedApiKeyAuth {
  readonly keyId: string;
  readonly organizationId: string;
  readonly keyPrefix: ApiKeyPrefix;
}

export type CachedApiKeyEntry =
  | {
      readonly status: "active";
      readonly keyId: string;
      readonly organizationId: string;
      readonly keyPrefix: ApiKeyPrefix;
    }
  | {
      readonly status: "invalid";
    };

export interface ApiKeyCache {
  get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null>;
  set(keyHash: ApiKeyHash, entry: CachedApiKeyEntry, ttlSeconds: number): Promise<void>;
  del(keyHash: ApiKeyHash): Promise<void>;
  acquireTouchLock(keyId: string): Promise<boolean>;
}

export const API_KEY_CACHE_TTL_SEC = 60;
export const API_KEY_INVALID_TTL_SEC = 15;
export const API_KEY_TOUCH_TTL_SEC = 300;

export function apiKeyCacheKey(keyHash: ApiKeyHash | string): string {
  return `apikey:${keyHash}`;
}

export function apiKeyTouchKey(keyId: string): string {
  return `apikey:touch:${keyId}`;
}

export interface AuthenticatedRequest {
  headers?: Record<string, string | string[] | undefined>;
  cyberledgerUser?: VerifiedUserAuth;
  cyberledgerApiKey?: VerifiedApiKeyAuth;
}

export function attachUserAuth(request: AuthenticatedRequest, auth: VerifiedUserAuth): void {
  request.cyberledgerUser = auth;
}

export function getAttachedUserAuth(request: AuthenticatedRequest): VerifiedUserAuth | undefined {
  return request.cyberledgerUser;
}

export function attachApiKeyAuth(request: AuthenticatedRequest, auth: VerifiedApiKeyAuth): void {
  request.cyberledgerApiKey = auth;
}

export function getAttachedApiKeyAuth(
  request: AuthenticatedRequest,
): VerifiedApiKeyAuth | undefined {
  return request.cyberledgerApiKey;
}

export function extractSingleHeader(
  headers: AuthenticatedRequest["headers"],
  headerName: string,
): string | null {
  if (!headers) {
    return null;
  }

  const target = headerName.toLowerCase();
  let value = headers[target];
  if (value === undefined) {
    for (const [key, candidate] of Object.entries(headers)) {
      if (key.toLowerCase() === target) {
        value = candidate;
        break;
      }
    }
  }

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
