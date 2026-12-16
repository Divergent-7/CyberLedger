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
