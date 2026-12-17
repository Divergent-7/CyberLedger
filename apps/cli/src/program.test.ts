import { afterAll, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { readCredentials } from "./config.js";
import type { CliDeps } from "./context.js";
import { ExitCode, type ExitCodeValue } from "./errors.js";
import type { FetchLike } from "./http.js";
import { run } from "./program.js";

const API = "https://api.cyberledger.dev";
const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ID = "33333333-3333-4333-8333-333333333333";
const TOKEN = `clp_${"a".repeat(64)}`;
const OTHER_TOKEN = `clp_${"b".repeat(64)}`;

const tempDirs: string[] = [];
afterAll(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

function newConfigDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "cyberledger-cli-test-"));
  tempDirs.push(dir);
  return join(dir, "cyberledger-cli");
}

interface RecordedCall {
  readonly method: string;
  readonly url: URL;
  readonly headers: Record<string, string>;
  readonly body: unknown;
}

type Route = (call: RecordedCall) => Response;
const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

function harness(routes: Record<string, Route | Route[]> = {}, overrides: Partial<CliDeps> = {}) {
  const calls: RecordedCall[] = [];
  const stdout: string[] = [];
  const stderr: string[] = [];
  const sleeps: number[] = [];
  let clock = Date.UTC(2026, 11, 17);
  const queues = new Map<string, Route[]>();

  const fetchMock: FetchLike = (input, init) => {
    const url = new URL(String(input));
    const call: RecordedCall = {
      method: init.method ?? "GET",
      url,
      headers: init.headers as Record<string, string>,
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const key = `${call.method} ${url.pathname}`;
    const route = routes[key];
    if (Array.isArray(route)) {
      const queue = queues.get(key) ?? [...route];
      queues.set(key, queue);
      const next = queue.length > 1 ? queue.shift() : queue[0];
      return Promise.resolve(next ? next(call) : json(500, { message: "exhausted" }));
    }
    return Promise.resolve(route ? route(call) : json(404, { message: `No route for ${key}` }));
  };

  const deps: CliDeps = {
    fetch: fetchMock,
    env: {},
    stdout: (text) => stdout.push(text),
    stderr: (text) => stderr.push(text),
    configDir: newConfigDir(),
    isTTY: false,
    sleep: (ms) => {
      sleeps.push(ms);
      clock += ms;
      return Promise.resolve();
    },
    now: () => clock,
    openBrowser: () => Promise.resolve(true),
    hostname: () => "dev-laptop",
    osInfo: () => "linux 6.1",
    ...overrides,
  };

  return {
    deps,
    calls,
    sleeps,
    out: () => stdout.join(""),
    err: () => stderr.join(""),
    outJson: () => JSON.parse(stdout.join("")) as unknown,
    errJson: () => JSON.parse(stderr.join("")) as { error: Record<string, unknown> },
    run: (args: string[]) => run(args, deps),
  };
}

const WHOAMI = {
  userId: USER_ID,
  email: "dev@example.com",
  organizationId: ORG_ID,
  organizationName: "Acme",
  role: "admin",
  credential: { kind: "personal_token", tokenId: ID, scope: "write", expiresAt: null },
};

const INCIDENT = {
  id: ID,
  organizationId: ORG_ID,
  attackerIp: "203.0.113.7",
  status: "open",
  riskScore: 92,
  severity: "critical",
  layersTouched: ["nginx", "linux_auth"],
  mitreTactics: ["TA0006"],
  mitreTechniques: ["T1110"],
  title: "SSH brute force followed by login",
  aiStoryline: null,
  remediationSteps: ["Rotate credentials"],
  analysisSource: "heuristic_fallback",
  timelineDigest: [],
  eventCount: 42,
  firstSeenAt: "2026-12-17T10:00:00.000Z",
  lastSeenAt: "2026-12-17T10:05:00.000Z",
  resolvedAt: null,
  resolvedBy: null,
  createdAt: "2026-12-17T10:00:00.000Z",
  updatedAt: "2026-12-17T10:05:00.000Z",
};

const HOST = {
  id: ID,
  organizationId: ORG_ID,
  hostKey: "web-01",
  hostname: "web-01",
  ipAddress: "10.0.0.5",
  osInfo: null,
  agentVersion: "0.4.0",
  status: "online",
  lastLogAt: null,
  lastSeenAt: null,
  createdAt: "2026-12-01T00:00:00.000Z",
};

const MITIGATION = {
  mitigation: {
    id: ID,
    organizationId: ORG_ID,
    incidentId: null,
    targetIp: "203.0.113.7",
    action: "block",
    triggerSource: "manual_operator",
    durationMinutes: 60,
    expiresAt: "2026-12-17T11:00:00.000Z",
    triggeredBy: USER_ID,
    createdAt: "2026-12-17T10:00:00.000Z",
  },
  deliveries: [],
};

describe("argument parsing and request building", () => {
  it("accepts global flags after the subcommand and maps filters onto the query string", async () => {
    const h = harness({ "GET /api/v1/incidents": () => json(200, { incidents: [INCIDENT] }) });
    const code = await h.run([
      "incidents",
      "list",
      "--status",
      "open",
      "--attacker-ip",
      "203.0.113.7",
      "--limit",
      "10",
      "--token",
      TOKEN,
      "--json",
    ]);

    expect(code).toBe(ExitCode.OK);
    expect(h.calls).toHaveLength(1);
    const call = h.calls[0];
    expect(call?.url.origin).toBe(API);
    expect(Object.fromEntries(call?.url.searchParams ?? [])).toEqual({
      status: "open",
      attacker_ip: "203.0.113.7",
      limit: "10",
    });
    expect(call?.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(call?.headers["User-Agent"]).toMatch(/^cyberledger-cli\//);
  });

  it("builds JSON bodies for mutations from flags and positional arguments", async () => {
    const h = harness({
      "POST /api/v1/mitigations/block": () => json(201, MITIGATION),
      "PATCH /api/v1/settings": (call) =>
        json(200, {
          organizationId: ORG_ID,
          autoBlockEnabled: true,
          autoBlockThreshold: 85,
          defaultBlockDurationMin: 60,
          customFieldMappings: {},
          noiseFilterEnabled: false,
          noiseFilterRules: (call.body as Record<string, unknown>).noise_filter_rules ?? {},
          createdAt: null,
          updatedAt: null,
        }),
    });
    h.deps.env.CYBERLEDGER_TOKEN = TOKEN;

    expect(
      await h.run(["mitigations", "block", "203.0.113.7", "--duration", "60", "--yes", "--json"]),
    ).toBe(ExitCode.OK);
    expect(h.calls[0]?.body).toEqual({ target_ip: "203.0.113.7", duration_minutes: 60 });

    expect(
      await h.run([
        "settings",
        "set",
        "--auto-block",
        "on",
        "--threshold",
        "85",
        "--noise-filter",
        "off",
        "--noise-filter-rules",
        '{"ignorePaths":["/health"]}',
      ]),
    ).toBe(ExitCode.OK);
    expect(h.calls[1]?.method).toBe("PATCH");
    expect(h.calls[1]?.body).toEqual({
      auto_block_enabled: true,
      auto_block_threshold: 85,
      noise_filter_enabled: false,
      noise_filter_rules: { ignorePaths: ["/health"] },
    });
  });

  it("rejects invalid input locally with exit 2 before any HTTP call", async () => {
    const h = harness();
    h.deps.env.CYBERLEDGER_TOKEN = TOKEN;
    const cases: string[][] = [
      ["incidents", "show", "not-a-uuid"],
      ["incidents", "set-status", ID, "closed"],
      ["incidents", "list", "--status", "bogus"],
      ["incidents", "list", "--limit", "500"],
      ["logs", "list", "--from", "yesterday"],
      ["mitigations", "block", "999.1.1.1", "--yes"],
      ["settings", "set", "--threshold", "500"],
      ["settings", "set"],
      ["settings", "set", "--auto-block", "maybe"],
      ["settings", "set", "--field-mappings", "{not json"],
      ["allowlist", "add", "--cidr", "10.0.0.0/99", "--label", "x"],
      ["tokens", "create", "--name", "x", "--scope", "admin"],
      ["tokens", "create", "--name", "x", "--expires-in-days", "0"],
      ["keys", "create"],
      ["frobnicate"],
    ];
    for (const args of cases) {
      expect({ args, code: await h.run([...args, "--json"]) }).toEqual({
        args,
        code: ExitCode.USAGE,
      });
    }
    expect(h.calls).toEqual([]);
  });

  it("prints help with examples and exits 0; no arguments prints help and exits 2", async () => {
    const h = harness();
    expect(await h.run(["incidents", "list", "--help"])).toBe(ExitCode.OK);
    expect(h.out()).toContain("Examples:");
    expect(h.out()).toContain("--attacker-ip");
    expect(await harness().run([])).toBe(ExitCode.USAGE);
  });
});

describe("--json output", () => {
  it("prints the API envelope unchanged on stdout and nothing else", async () => {
    const h = harness({ "GET /api/v1/hosts": () => json(200, { hosts: [HOST] }) });
    h.deps.env.CYBERLEDGER_TOKEN = TOKEN;

    expect(await h.run(["hosts", "list", "--json"])).toBe(ExitCode.OK);
    expect(h.outJson()).toEqual({ hosts: [HOST] });
    expect(h.err()).toBe("");
  });

  it("renders a human table without --json", async () => {
    const h = harness({ "GET /api/v1/incidents": () => json(200, { incidents: [INCIDENT] }) });
    h.deps.env.CYBERLEDGER_TOKEN = TOKEN;

    expect(await h.run(["incidents", "list"])).toBe(ExitCode.OK);
    const lines = h.out().trim().split("\n");
    expect(lines[0]).toMatch(/^ID\s+SEVERITY\s+STATUS\s+RISK\s+ATTACKER\s+TITLE\s+LAST SEEN$/);
    expect(lines[1]).toContain("critical");
    expect(lines[1]).toContain("203.0.113.7");
  });

  it("emits errors as a single JSON object on stderr with code, message, and hint", async () => {
    const h = harness();
    expect(await h.run(["whoami", "--json"])).toBe(ExitCode.AUTH);
    expect(h.out()).toBe("");
    expect(h.errJson()).toEqual({
      error: {
        code: "not_logged_in",
        message: "Not logged in",
        hint: expect.stringContaining("cyberledger-cli login"),
      },
    });
  });
});

describe("--yes enforcement", () => {
  const destructive: string[][] = [
    ["hosts", "delete", ID],
    ["keys", "delete", ID],
    ["keys", "revoke", ID],
    ["allowlist", "delete", ID],
    ["tokens", "revoke", ID],
    ["mitigations", "block", "203.0.113.7"],
    ["settings", "reset-telemetry"],
  ];

  it("refuses every destructive command without --yes and makes no request", async () => {
    for (const args of destructive) {
      const h = harness();
      h.deps.env.CYBERLEDGER_TOKEN = TOKEN;
      expect(await h.run([...args, "--json"])).toBe(ExitCode.USAGE);
      expect(h.errJson().error.code).toBe("confirmation_required");
      expect(h.calls).toEqual([]);
    }
  });

  it("runs the destructive request once --yes is passed", async () => {
    const h = harness({
      "POST /api/v1/settings/reset-telemetry": () =>
        json(200, { cleared: true, logsDeleted: 10, incidentsDeleted: 2, mitigationsDeleted: 1 }),
      "DELETE /api/v1/hosts/33333333-3333-4333-8333-333333333333": () => json(200, { host: HOST }),
    });
    h.deps.env.CYBERLEDGER_TOKEN = TOKEN;
    expect(await h.run(["settings", "reset-telemetry", "--yes"])).toBe(ExitCode.OK);
    expect(h.out()).toContain("Deleted 10 logs, 2 incidents, 1 mitigations.");
    expect(await h.run(["hosts", "delete", ID, "--yes"])).toBe(ExitCode.OK);
    expect(h.calls.map((c) => c.method)).toEqual(["POST", "DELETE"]);
  });
});

describe("exit codes for API failures", () => {
  const cases: [string, Route, ExitCodeValue, string][] = [
    ["401", () => json(401, { message: "Invalid token" }), ExitCode.AUTH, "unauthenticated"],
    [
      "403 read-only",
      () => json(403, { message: "This personal access token is read-only; use write" }),
      ExitCode.AUTH,
      "read_only_token",
    ],
    ["403 role", () => json(403, { message: "Owners only" }), ExitCode.AUTH, "forbidden"],
    ["404", () => json(404, { message: "Incident not found" }), ExitCode.NOT_FOUND, "not_found"],
    ["409", () => json(409, { message: "IP is allowlisted" }), ExitCode.CONFLICT, "conflict"],
    [
      "400",
      () =>
        json(400, { message: "Validation failed", issues: [{ path: "status", message: "bad" }] }),
      ExitCode.USAGE,
      "invalid_input",
    ],
    [
      "429",
      () => json(429, { message: "Too Many Requests" }),
      ExitCode.UNAVAILABLE,
      "rate_limited",
    ],
    ["503", () => json(503, { message: "down" }), ExitCode.UNAVAILABLE, "server_error"],
    ["bad shape", () => json(200, { incident: { id: 1 } }), ExitCode.ERROR, "unexpected_response"],
  ];

  for (const [label, route, exitCode, code] of cases) {
    it(`maps ${label} to exit ${exitCode} (${code})`, async () => {
      const h = harness({ [`GET /api/v1/incidents/${ID}`]: route });
      h.deps.env.CYBERLEDGER_TOKEN = TOKEN;
      expect(await h.run(["incidents", "show", ID, "--json"])).toBe(exitCode);
      const error = h.errJson().error;
      expect(error.code).toBe(code);
      expect(typeof error.message).toBe("string");
    });
  }

  it("maps network failures to exit 6 with a hint about --api-url", async () => {
    const h = harness({}, { fetch: () => Promise.reject(new Error("ECONNREFUSED")) });
    expect(await h.run(["health", "--json"])).toBe(ExitCode.UNAVAILABLE);
    expect(h.errJson().error).toMatchObject({ code: "network_error" });
    expect(String(h.errJson().error.hint)).toContain("--api-url");
  });
});

describe("credentials and login", () => {
  it("login --token verifies the token, then stores it with 0600 permissions", async () => {
    const h = harness({ "GET /api/v1/whoami": () => json(200, WHOAMI) });
    expect(await h.run(["login", "--token", TOKEN, "--json"])).toBe(ExitCode.OK);

    expect(h.calls[0]?.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(h.outJson()).toMatchObject({ loggedIn: true, apiUrl: API, whoami: WHOAMI });
    const stored = await readCredentials(h.deps.configDir);
    expect(stored).toMatchObject({
      apiUrl: API,
      token: TOKEN,
      tokenId: ID,
      organizationId: ORG_ID,
    });
    expect(statSync(join(h.deps.configDir, "credentials.json")).mode & 0o777).toBe(0o600);
    expect(statSync(h.deps.configDir).mode & 0o777).toBe(0o700);
  });

  it("login rejects malformed tokens and invalid tokens without storing anything", async () => {
    const malformed = harness();
    expect(await malformed.run(["login", "--token", "eyJhbGciOi.jwt", "--json"])).toBe(
      ExitCode.USAGE,
    );
    expect(malformed.calls).toEqual([]);

    const rejected = harness({ "GET /api/v1/whoami": () => json(401, { message: "Invalid" }) });
    expect(await rejected.run(["login", "--token", TOKEN])).toBe(ExitCode.AUTH);
    expect(await readCredentials(rejected.deps.configDir)).toBeNull();
  });

  it("prefers --token over CYBERLEDGER_TOKEN over stored credentials for the same API URL", async () => {
    const h = harness({ "GET /api/v1/whoami": () => json(200, WHOAMI) });
    expect(await h.run(["login", "--token", TOKEN])).toBe(ExitCode.OK);

    await h.run(["whoami", "--json"]);
    expect(h.calls.at(-1)?.headers.Authorization).toBe(`Bearer ${TOKEN}`);

    h.deps.env.CYBERLEDGER_TOKEN = OTHER_TOKEN;
    await h.run(["whoami"]);
    expect(h.calls.at(-1)?.headers.Authorization).toBe(`Bearer ${OTHER_TOKEN}`);

    await h.run(["whoami", "--token", `clp_${"c".repeat(64)}`]);
    expect(h.calls.at(-1)?.headers.Authorization).toBe(`Bearer clp_${"c".repeat(64)}`);
  });

  it("never sends a stored token to a different API URL", async () => {
    const h = harness({ "GET /api/v1/whoami": () => json(200, WHOAMI) });
    expect(await h.run(["login", "--token", TOKEN])).toBe(ExitCode.OK);
    const before = h.calls.length;

    expect(await h.run(["whoami", "--api-url", "https://evil.example", "--json"])).toBe(
      ExitCode.AUTH,
    );
    expect(h.calls.length).toBe(before);
    expect(h.errJson().error.code).toBe("not_logged_in");
  });

  it("device login starts a cli-client flow, polls until approved, and stores the token", async () => {
    const h = harness({
      "POST /api/v1/device-auth/start": () =>
        json(201, {
          device_code: "d".repeat(64),
          user_code: "ABCD-EFGH",
          verification_uri: "https://app.cyberledger.dev/pair",
          verification_uri_complete: "https://app.cyberledger.dev/pair?code=ABCD-EFGH",
          expires_in: 600,
          interval: 3,
        }),
      "POST /api/v1/device-auth/poll": [
        () => json(200, { status: "pending", interval: 3 }),
        () =>
          json(200, {
            status: "approved",
            client: "cli",
            token: TOKEN,
            token_id: ID,
            scope: "write",
            organization_id: ORG_ID,
            hostname: "dev-laptop",
          }),
      ],
      "GET /api/v1/whoami": () => json(200, WHOAMI),
    });

    expect(await h.run(["login", "--json"])).toBe(ExitCode.OK);
    expect(h.calls[0]?.body).toEqual({
      client: "cli",
      hostname: "dev-laptop",
      os_info: "linux 6.1",
    });
    expect(h.calls[0]?.headers.Authorization).toBeUndefined();
    expect(h.calls.filter((c) => c.url.pathname.endsWith("/poll"))).toHaveLength(2);
    expect(h.calls[1]?.body).toEqual({ device_code: "d".repeat(64) });
    expect(h.sleeps).toEqual([3000, 3000]);
    expect(h.err()).toContain("ABCD-EFGH");
    expect((await readCredentials(h.deps.configDir))?.token).toBe(TOKEN);
  });

  it("device login exits 3 when denied or when the code expires", async () => {
    const start = () =>
      json(201, {
        device_code: "d".repeat(64),
        user_code: "ABCD-EFGH",
        verification_uri: "u",
        verification_uri_complete: "u",
        expires_in: 9,
        interval: 3,
      });
    const denied = harness({
      "POST /api/v1/device-auth/start": start,
      "POST /api/v1/device-auth/poll": () => json(200, { status: "denied" }),
    });
    expect(await denied.run(["login", "--json"])).toBe(ExitCode.AUTH);
    expect(denied.err()).toContain('"code":"login_denied"');

    const pending = harness({
      "POST /api/v1/device-auth/start": start,
      "POST /api/v1/device-auth/poll": () => json(200, { status: "pending", interval: 3 }),
    });
    expect(await pending.run(["login"])).toBe(ExitCode.AUTH);
    expect(pending.sleeps).toEqual([3000, 3000, 3000]);
    expect(await readCredentials(pending.deps.configDir)).toBeNull();
  });

  it("logout removes stored credentials and --revoke revokes the token first", async () => {
    const h = harness({
      "GET /api/v1/whoami": () => json(200, WHOAMI),
      [`DELETE /api/v1/personal-tokens/${ID}`]: () =>
        json(200, {
          id: ID,
          userId: USER_ID,
          organizationId: ORG_ID,
          name: "dev-laptop-cli",
          scope: "write",
          tokenPrefix: TOKEN.slice(0, 16),
          lastUsedAt: null,
          expiresAt: null,
          revokedAt: "2026-12-17T00:00:00.000Z",
          createdAt: "2026-12-01T00:00:00.000Z",
        }),
    });
    expect(await h.run(["login", "--token", TOKEN])).toBe(ExitCode.OK);
    const before = h.out().length;
    expect(await h.run(["logout", "--revoke", "--json"])).toBe(ExitCode.OK);
    expect(h.calls.at(-1)?.method).toBe("DELETE");
    expect(JSON.parse(h.out().slice(before))).toEqual({
      loggedOut: true,
      revoked: true,
    });
    expect(await readCredentials(h.deps.configDir)).toBeNull();
  });

  it("ignores a corrupt credentials file instead of crashing", async () => {
    const h = harness();
    const dir = h.deps.configDir;
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "credentials.json"), "{not json");
    expect(await h.run(["whoami", "--json"])).toBe(ExitCode.AUTH);
    expect(h.errJson().error.code).toBe("not_logged_in");
  });

  it("health works without a token", async () => {
    const h = harness({
      "GET /health": () =>
        json(200, {
          status: "ok",
          database: "neondb",
          serverTime: "2026-12-17T00:00:00.000Z",
          postgresVersion: "PostgreSQL 17",
          branch: null,
          redis: "ok",
        }),
    });
    expect(await h.run(["health", "--json"])).toBe(ExitCode.OK);
    expect(h.calls[0]?.headers.Authorization).toBeUndefined();
    expect(h.outJson()).toMatchObject({ status: "ok", redis: "ok" });
  });
});
