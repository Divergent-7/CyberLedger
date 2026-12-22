import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { LabTrainingLine } from "@cyberledger/contracts";

import { ExitCode } from "../errors.js";
import { harness, json, newTempDir, type RecordedCall, TOKEN } from "../test-harness.js";
import type { LabExportSummary } from "./lab-export.js";

const FEATURES = ["total_events", "auth_failures", "error_ratio"];
const SINCE = "2026-12-19T00:00:00.000Z";
const UNTIL = "2026-12-20T00:00:00.000Z";
const ATTACKER = "192.168.56.101";
const PERSONA = "192.168.56.20";

const NOTES = [
  "start,end,from_ip,label,tool_and_command,notes",
  '2026-12-19 10:00,2026-12-19 10:20,192.168.56.101,brute_force,"hydra -l root ssh://192.168.56.102","fast, 4 threads"',
  "2026-12-19 11:00,2026-12-19 11:10,192.168.56.101,port_scan,nmap -sS,",
  "2026-12-19 09:00,2026-12-19 18:00,192.168.56.20,normal,alice,",
].join("\n");

const meta: LabTrainingLine = {
  type: "meta",
  features: FEATURES,
  since: SINCE,
  until: UNTIL,
  warmupFrom: "2026-12-18T22:55:00.000Z",
  ruleScorer: "typescript_fallback_heuristic",
};

function row(ip: string, ts: string, n: number): LabTrainingLine {
  return {
    type: "row",
    ip,
    ts,
    hostId: "019a4f30-7c1b-7000-8000-00000000000a",
    ruleScore: n * 5,
    features: { error_ratio: n / 10, total_events: n, auth_failures: n - 1 },
  };
}

const end = (rows: number, resumeSince: string | null = null): LabTrainingLine => ({
  type: "end",
  complete: resumeSince === null,
  resumeSince,
  rows,
  batches: rows,
  events: rows,
});

// Cairo is UTC+2: brute_force covers 08:00Z..09:20Z, port_scan 09:00Z..10:10Z, alice 07:00Z..16:00Z.
const TS1 = "2026-12-19T08:05:00.123456Z";
const TS2 = "2026-12-19T09:10:00.000001Z";
const TS3 = "2026-12-19T09:30:00.000000Z";
const TS4 = "2026-12-19T12:00:00.000000Z";
const TS5 = "2026-12-19T17:00:00.000000Z";
const STREAM: LabTrainingLine[] = [
  meta,
  row(ATTACKER, TS1, 3), // brute_force
  row(PERSONA, TS1, 1), // normal
  row("9.9.9.9", TS1, 2), // ip_not_in_notes
  row(ATTACKER, TS2, 4), // overlapping_attacks
  row(ATTACKER, TS3, 6), // port_scan
  row("9.9.9.9", TS3, 2), // ip_not_in_notes (same IP)
  row(ATTACKER, TS4, 7), // outside_attack_window
  row(PERSONA, TS4, 2), // normal
  row(PERSONA, TS5, 1), // outside_normal_window
  end(9),
];

const ndjson = (lines: readonly LabTrainingLine[]) =>
  lines.map((line) => `${JSON.stringify(line)}\n`).join("");

/** A 200 NDJSON response streamed in small chunks, optionally failing after `breakAfter` bytes. */
function streamed(text: string, breakAfter?: number): Response {
  const bytes = new TextEncoder().encode(text);
  let offset = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (breakAfter !== undefined && offset >= breakAfter) {
        controller.error(new Error("socket hang up"));
        return;
      }
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const size = breakAfter === undefined ? 37 : Math.min(37, breakAfter - offset);
      controller.enqueue(bytes.slice(offset, offset + size));
      offset += size;
    },
  });
  return new Response(body, { status: 200, headers: { "Content-Type": "application/x-ndjson" } });
}

function setup(extra: string[] = []) {
  const dir = newTempDir();
  const notes = join(dir, "notes.csv");
  writeFileSync(notes, NOTES);
  const args = (out: string, ...more: string[]) => [
    "lab",
    "export",
    "--since",
    SINCE,
    "--until",
    UNTIL,
    "--notes",
    notes,
    "--tz",
    "Africa/Cairo",
    "--out",
    join(dir, out),
    "--token",
    TOKEN,
    ...extra,
    ...more,
  ];
  return { dir, args };
}

const route = (responses: Array<(call: RecordedCall) => Response>) => ({
  "GET /api/v1/lab/training-rows": responses,
});

describe("lab export", () => {
  it("labels snapshots from notes.csv and writes CSV with a JSON summary", async () => {
    const { dir, args } = setup();
    const h = harness(route([() => streamed(ndjson(STREAM))]));

    const code = await h.run(
      args("train.csv", "--features-out", join(dir, "features.json"), "--json"),
    );

    expect(code).toBe(ExitCode.OK);
    expect(h.calls).toHaveLength(1);
    expect(Object.fromEntries(h.calls[0]?.url.searchParams ?? [])).toEqual({
      since: SINCE,
      until: UNTIL,
    });
    expect(h.calls[0]?.headers.Accept).toBe("application/x-ndjson");

    const lines = readFileSync(join(dir, "train.csv"), "utf8").trimEnd().split("\n");
    expect(lines[0]).toBe(
      "ip,ts,session_id,label,rule_score,total_events,auth_failures,error_ratio",
    );
    const cells = lines.slice(1).map((line) => line.split(","));
    expect(cells.map((c) => [c[0], c[1], c[3], c[4], c[5], c[6], c[7]])).toEqual([
      [ATTACKER, TS1, "brute_force", "15", "3", "2", "0.3"],
      [PERSONA, TS1, "normal", "5", "1", "0", "0.1"],
      [ATTACKER, TS3, "port_scan", "30", "6", "5", "0.6"],
      [PERSONA, TS4, "normal", "10", "2", "1", "0.2"],
    ]);
    // Both normal rows are one session (same IP, same day); attacks get their own.
    expect(cells[1]?.[2]).toBe(cells[3]?.[2]);
    expect(new Set(cells.map((c) => c[2])).size).toBe(3);

    expect(JSON.parse(readFileSync(join(dir, "features.json"), "utf8"))).toEqual(FEATURES);
    expect(readdirSync(dir).sort()).toEqual(["features.json", "notes.csv", "train.csv"]);

    const summary = h.outJson() as LabExportSummary;
    expect(summary).toEqual({
      rows: 4,
      file: join(dir, "train.csv"),
      format: "csv",
      featuresFile: join(dir, "features.json"),
      features: FEATURES,
      since: SINCE,
      until: UNTIL,
      firstTs: TS1,
      lastTs: TS4,
      rowsPerLabel: { brute_force: 1, normal: 2, port_scan: 1 },
      sessionsPerLabelPerDay: {
        brute_force: { "2026-12-19": 1 },
        normal: { "2026-12-19": 1 },
        port_scan: { "2026-12-19": 1 },
      },
      dropped: {
        failed_session: 0,
        ip_not_in_notes: 2,
        outside_attack_window: 1,
        outside_normal_window: 1,
        overlapping_attacks: 1,
      },
      ipsNotInNotes: 1,
      snapshots: 9,
    });
  });

  it("writes JSONL rows with identity columns first, then features in features.json order", async () => {
    const { dir, args } = setup();
    const h = harness(route([() => streamed(ndjson(STREAM))]));

    expect(await h.run(args("train.jsonl"))).toBe(ExitCode.OK);

    const rows = readFileSync(join(dir, "train.jsonl"), "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(rows).toHaveLength(4);
    expect(Object.keys(rows[0] ?? {})).toEqual([
      "ip",
      "ts",
      "session_id",
      "label",
      "rule_score",
      ...FEATURES,
    ]);
    expect(rows[0]).toMatchObject({ ip: ATTACKER, label: "brute_force", rule_score: 15 });
    expect(h.out()).toContain("Wrote 4 training rows");
    expect(h.out()).toContain("Dropped 5 of 9 snapshots");
  });

  it("follows resumeSince across responses with the same until", async () => {
    const { args } = setup();
    const first = [meta, row(ATTACKER, TS1, 3), end(1, TS3)];
    const second = [{ ...meta, since: TS3 }, row(ATTACKER, TS3, 6), end(1)];
    const h = harness(route([() => streamed(ndjson(first)), () => streamed(ndjson(second))]));

    expect(await h.run(args("train.csv", "--json"))).toBe(ExitCode.OK);

    expect(h.calls.map((c) => Object.fromEntries(c.url.searchParams))).toEqual([
      { since: SINCE, until: UNTIL },
      { since: TS3, until: UNTIL },
    ]);
    expect(h.sleeps).toEqual([]);
    expect((h.outJson() as LabExportSummary).rowsPerLabel).toEqual({
      brute_force: 1,
      port_scan: 1,
    });
  });

  it("resumes a broken stream from the unfinished snapshot time without duplicating rows", async () => {
    const { dir, args } = setup();
    const full = ndjson(STREAM);
    // Break inside the TS3 rows: TS1 and TS2 are complete, TS3 is not.
    const breakAt = full.indexOf(JSON.stringify(row("9.9.9.9", TS3, 2)));
    const resumed = ndjson([{ ...meta, since: TS3 }, ...STREAM.slice(5)]);
    const h = harness(route([() => streamed(full, breakAt), () => streamed(resumed)]));

    expect(await h.run(args("train.csv", "--json"))).toBe(ExitCode.OK);

    expect(h.calls.map((c) => c.url.searchParams.get("since"))).toEqual([SINCE, TS3]);
    expect(h.sleeps).toEqual([1_000]);
    const body = readFileSync(join(dir, "train.csv"), "utf8").trimEnd().split("\n");
    expect(body).toHaveLength(5);
    expect(body.filter((line) => line.includes(TS3))).toHaveLength(1);
    const summary = h.outJson() as LabExportSummary;
    expect(summary.snapshots).toBe(9);
    expect(summary.dropped.ip_not_in_notes).toBe(2);
  });

  it("refuses to overwrite --out without --force and leaves no partial file on failure", async () => {
    const { dir, args } = setup();
    writeFileSync(join(dir, "train.csv"), "keep me");

    const refused = harness(route([() => streamed(ndjson(STREAM))]));
    expect(await refused.run(args("train.csv", "--json"))).toBe(ExitCode.USAGE);
    expect(refused.errJson().error.code).toBe("output_exists");
    expect(refused.calls).toHaveLength(0);
    expect(readFileSync(join(dir, "train.csv"), "utf8")).toBe("keep me");

    const failing = harness(route([() => json(400, { message: "Validation failed" })]));
    expect(await failing.run(args("other.csv", "--json"))).toBe(ExitCode.USAGE);
    expect(readdirSync(dir).sort()).toEqual(["notes.csv", "train.csv"]);

    const forced = harness(route([() => streamed(ndjson(STREAM))]));
    expect(await forced.run(args("train.csv", "--force"))).toBe(ExitCode.OK);
    expect(readFileSync(join(dir, "train.csv"), "utf8")).toStartWith("ip,ts,session_id");
    expect(readdirSync(dir).sort()).toEqual(["notes.csv", "train.csv"]);
  });

  it("gives up after repeated truncation with a retryable error and no output", async () => {
    const { dir, args } = setup();
    const h = harness(route([() => streamed(ndjson([meta, row(ATTACKER, TS1, 3)]))]));

    expect(await h.run(args("train.csv", "--json"))).toBe(ExitCode.UNAVAILABLE);
    expect(h.errJson().error.code).toBe("stream_interrupted");
    expect(h.sleeps).toHaveLength(6);
    expect(readdirSync(dir)).toEqual(["notes.csv"]);
  });

  it("a broken --out - export does not claim nothing was written", async () => {
    const { args } = setup();
    const full = ndjson(STREAM);
    const breakAt = full.indexOf(JSON.stringify(row("9.9.9.9", TS3, 2)));
    const h = harness(route([() => streamed(full, breakAt), () => streamed(ndjson([meta]))]));
    const stdoutArgs = args("unused", "--json");
    stdoutArgs[stdoutArgs.indexOf("--out") + 1] = "-";

    expect(await h.run(stdoutArgs)).toBe(ExitCode.UNAVAILABLE);
    expect(h.out()).toContain(TS1);
    const { error } = h.errJson();
    expect(error.code).toBe("stream_interrupted");
    expect(String(error.hint)).not.toContain("nothing was written");
  });

  it("requires --tz for notes with times, before any request", async () => {
    const dir = newTempDir();
    writeFileSync(join(dir, "notes.csv"), NOTES);
    const h = harness();
    const code = await h.run([
      "lab",
      "export",
      "--since",
      "24h",
      "--notes",
      join(dir, "notes.csv"),
      "--out",
      join(dir, "t.csv"),
      "--token",
      TOKEN,
      "--json",
    ]);
    expect(code).toBe(ExitCode.USAGE);
    expect(h.errJson().error.message).toContain("--tz is required");
    expect(h.calls).toHaveLength(0);
  });
});
