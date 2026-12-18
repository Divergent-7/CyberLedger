import { describe, expect, it } from "bun:test";

import { normalizeIp } from "./field-mapper.js";

describe("normalizeIp", () => {
  it("skips legacy IPv4 spellings instead of reinterpreting them", () => {
    expect(normalizeIp("010.0.0.1")).toBeNull();
    expect(normalizeIp("167772161")).toBeNull();
    expect(normalizeIp("010.0.0.1, 203.0.113.45")).toBe("203.0.113.45");
  });

  it("keeps dotted-quad, port-suffixed and IPv4-mapped forms", () => {
    expect(normalizeIp("203.0.113.45:54321")).toBe("203.0.113.45");
    expect(normalizeIp("::ffff:203.0.113.45")).toBe("203.0.113.45");
    expect(normalizeIp("[2001:db8::1]:443")).toBe("2001:db8::1");
  });
});
