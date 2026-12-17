import { createHash, randomBytes } from "node:crypto";

declare const rawApiKeyBrand: unique symbol;
declare const apiKeyPrefixBrand: unique symbol;
declare const apiKeyHashBrand: unique symbol;

export type RawApiKey = string & { readonly [rawApiKeyBrand]: true };
export type ApiKeyPrefix = string & { readonly [apiKeyPrefixBrand]: true };
export type ApiKeyHash = string & { readonly [apiKeyHashBrand]: true };

export interface GeneratedApiKey {
  readonly rawKey: RawApiKey;
  readonly keyPrefix: ApiKeyPrefix;
  readonly keyHash: ApiKeyHash;
}

export const API_KEY_PREFIX_LENGTH = 16;

const RAW_API_KEY_PATTERN = /^cl_(live|test)_[0-9a-f]{64}$/;

export function generateApiKey(): GeneratedApiKey {
  const secretHex = randomBytes(32).toString("hex");
  const rawKey = `cl_live_${secretHex}` as RawApiKey;
  const keyPrefix = rawKey.slice(0, API_KEY_PREFIX_LENGTH) as ApiKeyPrefix;
  const keyHash = hashApiKey(rawKey);

  return { rawKey, keyPrefix, keyHash };
}

export function parseRawApiKey(input: string): RawApiKey | null {
  if (!RAW_API_KEY_PATTERN.test(input)) {
    return null;
  }
  return input as RawApiKey;
}

export function hashApiKey(rawKey: RawApiKey): ApiKeyHash {
  return createHash("sha256").update(rawKey, "utf8").digest("hex") as ApiKeyHash;
}

// ---------------------------------------------------------------------------
// Personal access tokens (management API credentials). Same shape as ingest API keys
// (random 32-byte secret, SHA-256 hash at rest, 16-char display prefix) but a distinct
// `clp_` prefix so the guard can tell them apart from Neon Auth JWTs and ingest keys.
// ---------------------------------------------------------------------------

declare const rawPersonalTokenBrand: unique symbol;
declare const personalTokenHashBrand: unique symbol;

export type RawPersonalToken = string & { readonly [rawPersonalTokenBrand]: true };
export type PersonalTokenHash = string & { readonly [personalTokenHashBrand]: true };

export interface GeneratedPersonalToken {
  readonly rawToken: RawPersonalToken;
  readonly tokenPrefix: string;
  readonly tokenHash: PersonalTokenHash;
}

export const PERSONAL_TOKEN_MARKER = "clp_";
const RAW_PERSONAL_TOKEN_PATTERN = /^clp_[0-9a-f]{64}$/;

export function generatePersonalToken(): GeneratedPersonalToken {
  const rawToken = `${PERSONAL_TOKEN_MARKER}${randomBytes(32).toString("hex")}` as RawPersonalToken;
  return {
    rawToken,
    tokenPrefix: rawToken.slice(0, API_KEY_PREFIX_LENGTH),
    tokenHash: hashPersonalToken(rawToken),
  };
}

/** True when a bearer credential claims to be a personal token (vs. a Neon Auth JWT). */
export function looksLikePersonalToken(input: string): boolean {
  return input.startsWith(PERSONAL_TOKEN_MARKER);
}

export function parseRawPersonalToken(input: string): RawPersonalToken | null {
  return RAW_PERSONAL_TOKEN_PATTERN.test(input) ? (input as RawPersonalToken) : null;
}

export function hashPersonalToken(rawToken: RawPersonalToken): PersonalTokenHash {
  return createHash("sha256").update(rawToken, "utf8").digest("hex") as PersonalTokenHash;
}
