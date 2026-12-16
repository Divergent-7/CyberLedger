import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";

import {
  API_KEY_PREFIX_LENGTH,
  generateApiKey,
  hashApiKey,
  parseRawApiKey,
} from "./api-key.crypto.js";

describe("api-key.crypto", () => {
  it("generates a 72-char cl_live key with 16-char prefix and 64-char SHA-256 hash", () => {
    const generated = generateApiKey();

    expect(generated.rawKey).toMatch(/^cl_live_[0-9a-f]{64}$/);
    expect(generated.rawKey).toHaveLength(72);
    expect(generated.keyPrefix).toHaveLength(API_KEY_PREFIX_LENGTH);
    expect<string>(generated.keyPrefix).toBe(generated.rawKey.slice(0, 16));
    expect(generated.keyHash).toMatch(/^[0-9a-f]{64}$/);

    const expectedSha256 = createHash("sha256").update(generated.rawKey, "utf8").digest("hex");
    expect<string>(generated.keyHash).toBe(expectedSha256);
  });

  it("generates unique random keys on consecutive calls", () => {
    const first = generateApiKey();
    const second = generateApiKey();

    expect(first.rawKey).not.toBe(second.rawKey);
    expect(first.keyHash).not.toBe(second.keyHash);
  });

  it("parses valid cl_live and cl_test keys and rejects malformed inputs", () => {
    const validLive = `cl_live_${"a".repeat(64)}`;
    const validTest = `cl_test_${"0123456789abcdef".repeat(4)}`;

    expect<string | null>(parseRawApiKey(validLive)).toBe(validLive);
    expect<string | null>(parseRawApiKey(validTest)).toBe(validTest);

    const invalidInputs = [
      "",
      `cl_live_${"A".repeat(64)}`,
      `cl_live_${"a".repeat(63)}`,
      `cl_live_${"a".repeat(65)}`,
      `cl_prod_${"a".repeat(64)}`,
      `sk_live_${"a".repeat(64)}`,
      ` ${validLive}`,
      `${validLive} `,
      `cl_live_${"g".repeat(64)}`,
    ];

    for (const input of invalidInputs) {
      expect(parseRawApiKey(input)).toBeNull();
    }
  });

  it("hashes a parsed raw key deterministically", () => {
    const parsed = parseRawApiKey(`cl_test_${"f".repeat(64)}`);
    expect(parsed).not.toBeNull();
    if (!parsed) {
      return;
    }

    expect(hashApiKey(parsed)).toBe(hashApiKey(parsed));
    expect(hashApiKey(parsed)).toHaveLength(64);
  });
});
