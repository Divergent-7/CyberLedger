import { describe, expect, test } from "bun:test";

import { IpSchema, normalizeCidrInput } from "./validation.js";

// Octal, hex, short and integer IPv4 spellings. ipaddr.js reads "010" as octal 8,
// Postgres `inet` reads it as decimal 10 or rejects the form outright.
const LEGACY_IPV4 = [
  "010.0.0.1",
  "1.2.3.04",
  "10.1",
  "167772161",
  "0x0a.0.0.1",
  "::ffff:010.0.0.1",
  "::ffff:0x0a.0.0.1",
];

describe("IP validation rejects legacy IPv4 forms", () => {
  test.each(LEGACY_IPV4)("%s", (value) => {
    expect(IpSchema.safeParse(value).success).toBe(false);
    expect(normalizeCidrInput(value)).toBeNull();
    expect(normalizeCidrInput(`${value}/32`)).toBeNull();
  });

  test("dotted-quad IPv4 and IPv6 still pass", () => {
    expect(IpSchema.safeParse("10.0.0.1").success).toBe(true);
    expect(IpSchema.safeParse("::ffff:1.2.3.4").success).toBe(true);
    expect(normalizeCidrInput("10.0.0.5/8")).toBe("10.0.0.0/8");
    expect(normalizeCidrInput("::ffff:1.2.3.4")).toBe("::ffff:102:304/128");
  });
});
