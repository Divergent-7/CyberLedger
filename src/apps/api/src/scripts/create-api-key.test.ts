import { describe, expect, it } from "bun:test";

import { parseCreateApiKeyArgs } from "./create-api-key.js";

const VALID_ORG = "22222222-2222-4222-8222-222222222222";

describe("parseCreateApiKeyArgs", () => {
  it("parses space-separated flags and defaults json to false", () => {
    const parsed = parseCreateApiKeyArgs(["--org", VALID_ORG, "--name", "  prod-host-01  "]);

    expect(parsed).toEqual({
      organizationId: VALID_ORG,
      name: "prod-host-01",
      json: false,
    });
  });

  it("parses equals-separated flags and --json", () => {
    const parsed = parseCreateApiKeyArgs([`--org=${VALID_ORG}`, "--name=nginx-ingest", "--json"]);

    expect(parsed).toEqual({
      organizationId: VALID_ORG,
      name: "nginx-ingest",
      json: true,
    });
  });

  it("rejects missing flags, invalid UUIDs, empty or overlong names, and unknown flags", () => {
    expect(() => parseCreateApiKeyArgs(["--name", "collector"])).toThrow(/--org/);
    expect(() => parseCreateApiKeyArgs(["--org", VALID_ORG])).toThrow(/--name/);
    expect(() => parseCreateApiKeyArgs(["--org", "not-a-uuid", "--name", "collector"])).toThrow(
      /UUID/,
    );
    expect(() => parseCreateApiKeyArgs(["--org", VALID_ORG, "--name", "   "])).toThrow(/--name/);
    expect(() => parseCreateApiKeyArgs(["--org", VALID_ORG, "--name", "x".repeat(121)])).toThrow(
      /120/,
    );
    expect(() => parseCreateApiKeyArgs(["--org", VALID_ORG, "--name", "ok", "--unknown"])).toThrow(
      /Unknown argument/,
    );
    expect(() => parseCreateApiKeyArgs(["--org", "--name", "ok"])).toThrow(/Missing value/);
  });
});
