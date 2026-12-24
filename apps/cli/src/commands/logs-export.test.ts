import { describe, expect, it } from "bun:test";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { ApiNormalizedLog } from "@cyberledger/contracts";

import { ExitCode } from "../errors.js";
import {
  harness,
  json,
  newTempDir,
  ORG_ID,
  type RecordedCall,
  resetMidBody,
  TOKEN,
} from "../test-harness.js";
import { csvField, LOG_EXPORT_COLUMNS, parseTimeFlag } from "./logs-export.js";

const NOW = "2026-12-17T00:00:00.000Z";

function makeLog(n: number, timestamp: string, overrides: Partial<ApiNormalizedLog> = {}) {
  return {
    id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    organizationId: ORG_ID,
    hostId: null,
    incidentId: null,
    timestamp,
    ingestedAt: timestamp,
    sourceLayer: "linux_auth",
    serviceName: "sshd",
    srcIp: "203.0.113.7",
    srcPort: 51234,
    dstIp: null,
    dstPort: 22,
    username: "root",
    httpMethod: null,
    endpoint: null,
    statusCode: null,
    action: "ssh_login",
    outcome: "failure",
    severityInitial: "medium",
    rawMessage: `Failed password for root (${n})`,
    rawData: { pid: n },
    ...overrides,
  } satisfies ApiNormalizedLog;
}

type Log = ReturnType<typeof makeLog>;

/**
 * Serves a scripted sequence of pages: page i is returned for the cursor page i-1 handed out.
 * Requests with any other cursor fail, so the test proves the CLI follows `nextCursor` exactly.
 */
function pagedLogs(pages: readonly (readonly Log[])[], total = pages.flat().length) {
  return (call: RecordedCall): Response => {
    const cursor = call.url.searchParams.get("cursor");
    const index = cursor === null ? 0 : Number(cursor.replace("cursor-", ""));
    const page = pages[index];
    if (page === undefined) return json(400, { message: `unknown cursor ${cursor}` });
    const last = index === pages.length - 1;
    return json(200, {
      logs: page,
      total,
      limit: Number(call.url.searchParams.get("limit")),
      offset: 0,
      nextCursor: last ? null : `cursor-${index + 1}`,
    });
  };
}

const T1 = "2026-12-16T10:00:02.000Z";
const T2 = "2026-12-16T10:00:01.000Z"; // shared by rows on both sides of a page boundary
const T3 = "2026-12-16T10:00:00.000Z";
const PAGES = [
  [makeLog(1, T1), makeLog(5, T2)],
  [makeLog(4, T2), makeLog(3, T2)],
  [makeLog(2, T3)],
];

function outputs(dir: string): string[] {
  return readdirSync(dir).sort();
}

const exportArgs = (out: string, ...extra: string[]) => [
  "logs",
  "export",
  "--since",
  "24h",
  "--out",
  out,
  "--token",
  TOKEN,
  ...extra,
];

describe("logs export", () => {
  it("follows nextCursor across pages, keeping rows that share a timestamp, and writes JSONL", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.jsonl");
    const h = harness({ "GET /api/v1/logs": pagedLogs(PAGES) });

    const code = await h.run(
      exportArgs(
        out,
        "--src-ip",
        "203.0.113.7",
        "--layer",
        "linux_auth",
        "--page-size",
        "2",
        "--json",
      ),
    );

    expect(code).toBe(ExitCode.OK);
    expect(h.calls.map((c) => c.url.searchParams.get("cursor"))).toEqual([
      null,
      "cursor-1",
      "cursor-2",
    ]);
    for (const call of h.calls) {
      const { cursor: _cursor, ...query } = Object.fromEntries(call.url.searchParams);
      expect(query).toEqual({
        from: "2026-12-16T00:00:00.000Z",
        to: NOW,
        src_ip: "203.0.113.7",
        source_layer: "linux_auth",
        limit: "2",
      });
    }

    const lines = readFileSync(out, "utf8").trimEnd().split("\n");
    const ids = lines.map((line) => (JSON.parse(line) as Log).id);
    expect(ids).toEqual(PAGES.flat().map((log) => log.id));
    expect(new Set(ids).size).toBe(5);
    expect(JSON.parse(lines[0] ?? "")).toEqual(PAGES[0]?.[0]);

    expect(h.outJson()).toEqual({
      rows: 5,
      file: out,
      format: "jsonl",
      since: "2026-12-16T00:00:00.000Z",
      until: NOW,
    });
    expect(h.err()).toBe(""); // stderr is not a TTY: no progress
    expect(outputs(dir)).toEqual(["lab.jsonl"]);
  });

  it("writes CSV with a stable header, RFC 4180 escaping, and rawData as one JSON column", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.csv");
    const tricky = makeLog(1, T1, {
      rawMessage: 'GET /a,b "quoted"\nsecond line',
      rawData: { path: "/a,b", note: 'say "hi"' },
      srcPort: null,
      username: null,
    });
    const h = harness({ "GET /api/v1/logs": pagedLogs([[tricky], [makeLog(2, T2)]]) });

    expect(await h.run(exportArgs(out, "--until", "2026-12-16T12:00:00Z"))).toBe(ExitCode.OK);

    const csv = readFileSync(out, "utf8");
    const [header] = csv.split("\n");
    expect(header).toBe(LOG_EXPORT_COLUMNS.join(","));
    expect(csv).toContain(
      `${tricky.id},${ORG_ID},,,${T1},${T1},linux_auth,sshd,203.0.113.7,,,22,,,,,ssh_login,failure,medium,` +
        `"GET /a,b ""quoted""\nsecond line","{""path"":""/a,b"",""note"":""say \\""hi\\""""}"\n`,
    );
    expect(csv.endsWith(`Failed password for root (2),"{""pid"":2}"\n`)).toBe(true);
    expect(h.out()).toContain("Exported 2 logs");
  });

  it("--format overrides the extension and --out - streams to stdout with the summary on stderr", async () => {
    const h = harness({ "GET /api/v1/logs": pagedLogs([[makeLog(1, T1)]]) });

    expect(await h.run(exportArgs("-", "--format", "csv", "--json"))).toBe(ExitCode.OK);

    expect(h.out()).toBe(
      `${LOG_EXPORT_COLUMNS.join(",")}\n${makeLog(1, T1).id},${ORG_ID},,,${T1},${T1},linux_auth,sshd,203.0.113.7,51234,,22,root,,,,ssh_login,failure,medium,Failed password for root (1),"{""pid"":1}"\n`,
    );
    expect(JSON.parse(h.err())).toMatchObject({ rows: 1, file: "-", format: "csv" });
  });

  it("removes the temp file and leaves no output when a later page fails", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.jsonl");
    const pages = pagedLogs(PAGES);
    const h = harness({
      "GET /api/v1/logs": (call) =>
        call.url.searchParams.get("cursor") === "cursor-2"
          ? json(401, { message: "Invalid, expired, or revoked personal access token" })
          : pages(call),
    });

    expect(await h.run(exportArgs(out, "--json"))).toBe(ExitCode.AUTH);

    expect(h.errJson().error).toMatchObject({ code: "unauthenticated", status: 401 });
    expect(h.calls).toHaveLength(3);
    expect(outputs(dir)).toEqual([]);
  });

  it("refuses to overwrite an existing file without --force, and replaces it with --force", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.jsonl");
    writeFileSync(out, "old\n");

    const refused = harness({ "GET /api/v1/logs": pagedLogs(PAGES) });
    expect(await refused.run(exportArgs(out, "--json"))).toBe(ExitCode.USAGE);
    expect(refused.errJson().error).toMatchObject({ code: "output_exists" });
    expect(String(refused.errJson().error.hint)).toContain("--force");
    expect(refused.calls).toHaveLength(0);
    expect(readFileSync(out, "utf8")).toBe("old\n");

    const forced = harness({ "GET /api/v1/logs": pagedLogs(PAGES) });
    expect(await forced.run(exportArgs(out, "--force"))).toBe(ExitCode.OK);
    expect(readFileSync(out, "utf8").trimEnd().split("\n")).toHaveLength(5);
    expect(outputs(dir)).toEqual(["lab.jsonl"]);
  });

  it("rejects invalid or empty time ranges before making any request", async () => {
    const dir = newTempDir();
    for (const extra of [
      ["--until", "2026-12-15T00:00:00Z"], // until before since (24h ago)
      ["--since", "yesterday"],
      ["--until", "48x"],
    ]) {
      const h = harness();
      expect(await h.run(exportArgs(join(dir, "x.csv"), ...extra, "--json"))).toBe(ExitCode.USAGE);
      expect(h.errJson().error.code).toBe("invalid_input");
      expect(h.calls).toHaveLength(0);
    }
    expect(outputs(dir)).toEqual([]);

    const missing = harness();
    expect(await missing.run(["logs", "export", "--out", "x.csv", "--token", TOKEN])).toBe(
      ExitCode.USAGE,
    );
    expect(missing.err()).toContain("--since");
  });

  it("retries rate-limited pages with backoff, then continues from the same cursor", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.jsonl");
    const pages = pagedLogs(PAGES);
    let limited = 2;
    const h = harness({
      "GET /api/v1/logs": (call) => {
        if (call.url.searchParams.get("cursor") === "cursor-1" && limited > 0) {
          limited -= 1;
          return json(429, { message: "ThrottlerException: Too Many Requests" });
        }
        return pages(call);
      },
    });

    expect(await h.run(exportArgs(out))).toBe(ExitCode.OK);
    expect(h.sleeps).toEqual([1000, 2000]);
    expect(h.calls.map((c) => c.url.searchParams.get("cursor"))).toEqual([
      null,
      "cursor-1",
      "cursor-1",
      "cursor-1",
      "cursor-2",
    ]);
    expect(readFileSync(out, "utf8").trimEnd().split("\n")).toHaveLength(5);
  });

  it("retries a page whose body broke mid-read", async () => {
    const dir = newTempDir();
    const out = join(dir, "lab.jsonl");
    const pages = pagedLogs(PAGES);
    let resets = 1;
    const h = harness({
      "GET /api/v1/logs": (call) => {
        if (call.url.searchParams.get("cursor") === "cursor-1" && resets > 0) {
          resets -= 1;
          return resetMidBody();
        }
        return pages(call);
      },
    });

    expect(await h.run(exportArgs(out))).toBe(ExitCode.OK);
    expect(h.sleeps).toEqual([1000]);
    expect(readFileSync(out, "utf8").trimEnd().split("\n")).toHaveLength(5);
  });

  it("fails cleanly against an API without cursor paging", async () => {
    const dir = newTempDir();
    const h = harness({
      "GET /api/v1/logs": () =>
        json(200, { logs: [makeLog(1, T1)], total: 1, limit: 1000, offset: 0 }),
    });
    expect(await h.run(exportArgs(join(dir, "lab.csv"), "--json"))).toBe(ExitCode.ERROR);
    expect(h.errJson().error.code).toBe("unsupported_api");
    expect(outputs(dir)).toEqual([]);
  });

  it("draws progress on stderr only when stderr is a terminal", async () => {
    const dir = newTempDir();
    const h = harness({ "GET /api/v1/logs": pagedLogs(PAGES) }, { stderrIsTTY: true });
    expect(await h.run(exportArgs(join(dir, "lab.jsonl")))).toBe(ExitCode.OK);
    expect(h.err()).toContain("Exported 5 of ~5 logs");
    expect(h.out()).not.toContain("of ~");
    expect(existsSync(join(dir, "lab.jsonl"))).toBe(true);
  });
});

describe("logs export helpers", () => {
  it("quotes CSV fields only when needed", () => {
    expect(csvField("plain")).toBe("plain");
    expect(csvField("a,b")).toBe('"a,b"');
    expect(csvField('say "hi"')).toBe('"say ""hi"""');
    expect(csvField("line\nbreak")).toBe('"line\nbreak"');
    expect(csvField("cr\rlf")).toBe('"cr\rlf"');
  });

  it("parses durations and ISO timestamps", () => {
    const now = Date.parse(NOW);
    expect(parseTimeFlag("--since", "90m", now).toISOString()).toBe("2026-12-16T22:30:00.000Z");
    expect(parseTimeFlag("--since", "7d", now).toISOString()).toBe("2026-12-10T00:00:00.000Z");
    expect(parseTimeFlag("--since", "2026-12-01", now).toISOString()).toBe(
      "2026-12-01T00:00:00.000Z",
    );
    expect(parseTimeFlag("--since", "2026-12-01T08:00:00+02:00", now).toISOString()).toBe(
      "2026-12-01T06:00:00.000Z",
    );
    expect(() => parseTimeFlag("--since", "1 week", now)).toThrow("--since");
  });
});
