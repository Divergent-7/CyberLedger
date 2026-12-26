import { describe, expect, it } from "bun:test";

import { CliError } from "../errors.js";
import { Labeller, localDay, parseCsv, parseLocalTime, parseNotes } from "./lab-notes.js";

const HEADER = "start,end,from_ip,label,tool_and_command,notes";

const NOTES_CSV = [
  HEADER,
  '2026-12-19 10:00,2026-12-19 10:20,192.168.56.101,brute_force,"hydra -l root -P rockyou.txt ssh://192.168.56.102","fast, 4 ""threads"""',
  "2026-12-19 11:00,2026-12-19 11:10,192.168.56.101,port_scan,nmap -sS 192.168.56.102,",
  "2026-12-19 09:00,2026-12-19 18:00,192.168.56.20,Normal,persona alice browsing,",
  "2026-12-19 14:00,2026-12-19 14:10,192.168.56.103,web_scan,nikto -h 192.168.56.102,",
  "2026-12-19 14:30,2026-12-19 14:40,192.168.56.103,sql_injection,sqlmap -u ...,",
].join("\r\n");

const at = (iso: string) => Date.parse(iso);

describe("notes.csv parsing", () => {
  it("parses RFC 4180 fields with commas, doubled quotes and a BOM", () => {
    expect(parseCsv(`\uFEFFa,b\n"x, y","say ""hi"""\n\n`)).toEqual([
      ["a", "b"],
      ["x, y", 'say "hi"'],
    ]);
    expect(() => parseCsv('a\n"open')).toThrow(CliError);
  });

  it("converts local wall times with --tz, including across DST", () => {
    // Cairo is UTC+2 in December.
    expect(parseLocalTime("2026-12-19 10:00", "Africa/Cairo")).toBe(at("2026-12-19T08:00:00Z"));
    // London is UTC+1 in July and UTC+0 in December.
    expect(parseLocalTime("2026-07-01 10:00", "Europe/London")).toBe(at("2026-07-01T09:00:00Z"));
    expect(parseLocalTime("2026-12-01 10:00", "Europe/London")).toBe(at("2026-12-01T10:00:00Z"));
    expect(parseLocalTime("2026-12-19 10:00", "UTC")).toBe(at("2026-12-19T10:00:00Z"));
    expect(parseLocalTime("2026-12-19 10:00:42", "Africa/Cairo")).toBe(at("2026-12-19T08:00:42Z"));
    expect(parseLocalTime("2026-12-19 10:00:60", "UTC")).toBeNull();
    expect(parseLocalTime("2026-12-19 10:00:5", "UTC")).toBeNull();
    expect(parseLocalTime("2026-02-30 10:00", "UTC")).toBeNull();
    expect(parseLocalTime("2026-12-19 25:00", "UTC")).toBeNull();
    expect(parseLocalTime("19/12/2026 10:00", "UTC")).toBeNull();
    expect(localDay(at("2026-12-19T22:30:00Z"), "Africa/Cairo")).toBe("2026-12-20");
  });

  it("parses rows, lower-cases labels and gives each attack row a stable session id", () => {
    const rows = parseNotes(NOTES_CSV, "Africa/Cairo");
    expect(rows.map((r) => [r.line, r.ip, r.label])).toEqual([
      [2, "192.168.56.101", "brute_force"],
      [3, "192.168.56.101", "port_scan"],
      [4, "192.168.56.20", "normal"],
      [5, "192.168.56.103", "web_scan"],
      [6, "192.168.56.103", "sql_injection"],
    ]);
    expect(rows[0]?.startMs).toBe(at("2026-12-19T08:00:00Z"));
    expect(rows[0]?.endMs).toBe(at("2026-12-19T08:20:00Z"));
    expect(rows[0]?.sessionId).toMatch(/^[0-9a-f]{16}$/);
    expect(parseNotes(NOTES_CSV, "Africa/Cairo")[0]?.sessionId).toBe(rows[0]?.sessionId);
    expect(new Set(rows.map((r) => r.sessionId)).size).toBe(rows.length);
  });

  it("requires --tz whenever the notes have rows, and rejects bad input with the line number", () => {
    expect(parseNotes(HEADER, undefined)).toEqual([]);
    expect(() => parseNotes(NOTES_CSV, undefined)).toThrow(/--tz is required/);
    expect(() => parseNotes(NOTES_CSV, "Mars/Olympus")).toThrow(/unknown time zone/);
    expect(() => parseNotes("start,end,from_ip\n", "UTC")).toThrow(/missing column/);
    const bad = (row: string) => () => parseNotes(`${HEADER}\n${row}`, "UTC");
    expect(bad("2026-12-19,2026-12-19 10:00,10.0.0.1,x,,")).toThrow(/line 2: bad start/);
    expect(bad("2026-12-19 11:00,2026-12-19 10:00,10.0.0.1,x,,")).toThrow(/end is before start/);
    expect(bad("2026-12-19 10:00,2026-12-19 11:00,10.0.0.999,x,,")).toThrow(/bad from_ip/);
    expect(bad("2026-12-19 10:00,2026-12-19 11:00,10.0.0.1,,,")).toThrow(/empty label/);
  });
});

describe("labelling rules", () => {
  const labeller = new Labeller(parseNotes(NOTES_CSV, "Africa/Cairo"), "Africa/Cairo");
  const label = (ip: string, iso: string) => labeller.label(ip, at(iso));

  it("labels an attacker's snapshots from start to end + 60 minutes with the row's session", () => {
    const [brute] = parseNotes(NOTES_CSV, "Africa/Cairo");
    for (const iso of ["2026-12-19T08:00:00Z", "2026-12-19T08:20:00Z", "2026-12-19T08:59:59Z"]) {
      expect(label("192.168.56.101", iso)).toEqual({
        kept: true,
        label: "brute_force",
        sessionId: brute?.sessionId ?? "",
      });
    }
    expect(label("192.168.56.101", "2026-12-19T09:30:00Z")).toMatchObject({ label: "port_scan" });
    expect(label("192.168.56.101", "2026-12-19T10:10:00Z")).toMatchObject({ label: "port_scan" });
  });

  it("drops attacker snapshots outside every attack window, and inside two at once", () => {
    expect(label("192.168.56.101", "2026-12-19T07:59:00Z")).toEqual({
      kept: false,
      reason: "outside_attack_window",
    });
    expect(label("192.168.56.101", "2026-12-19T10:11:00Z")).toEqual({
      kept: false,
      reason: "outside_attack_window",
    });
    // brute_force's tail (until 09:20Z) overlaps port_scan (from 09:00Z).
    expect(label("192.168.56.101", "2026-12-19T09:10:00Z")).toEqual({
      kept: false,
      reason: "overlapping_attacks",
    });
    expect(label("192.168.56.103", "2026-12-19T12:45:00Z")).toEqual({
      kept: false,
      reason: "overlapping_attacks",
    });
  });

  it("labels normal personas inside their windows with one session per row per local day", () => {
    const morning = label("192.168.56.20", "2026-12-19T07:00:00Z");
    const evening = label("192.168.56.20", "2026-12-19T15:59:00Z");
    expect(morning).toMatchObject({ kept: true, label: "normal" });
    expect(morning).toEqual(evening);
    expect(label("192.168.56.20", "2026-12-19T16:01:00Z")).toEqual({
      kept: false,
      reason: "outside_normal_window",
    });
    const nextDay = new Labeller(
      parseNotes(`${HEADER}\n2026-12-19 09:00,2026-12-21 09:00,192.168.56.20,normal,,`, "UTC"),
      "UTC",
    );
    const day1 = nextDay.label("192.168.56.20", at("2026-12-19T10:00:00Z"));
    const day2 = nextDay.label("192.168.56.20", at("2026-12-20T10:00:00Z"));
    expect(day1.kept && day2.kept && day1.sessionId !== day2.sessionId).toBe(true);
    // Block mode reuses an address for another person later the same day.
    const reused = new Labeller(
      parseNotes(
        [
          HEADER,
          "2026-12-19 09:00:00,2026-12-19 10:00:00,192.168.56.120,normal,,",
          "2026-12-19 11:15:00,2026-12-19 12:00:00,192.168.56.120,normal,,",
        ].join("\n"),
        "UTC",
      ),
      "UTC",
    );
    const first = reused.label("192.168.56.120", at("2026-12-19T09:30:00Z"));
    const second = reused.label("192.168.56.120", at("2026-12-19T11:30:00Z"));
    expect(first.kept && second.kept && first.sessionId !== second.sessionId).toBe(true);
  });

  it("drops a session the runner recorded as an error instead of labelling it an attack", () => {
    // attack_runner.py writes this row when a session fails before its tool runs.
    const failed = new Labeller(
      parseNotes(
        [
          HEADER,
          "2026-12-19 10:00,2026-12-19 10:00,192.168.56.101,sql_injection,,error: could not set DVWA security level to low",
          "2026-12-19 10:30,2026-12-19 10:40,192.168.56.101,port_scan,nmap -sS 192.168.56.102,exit code 0",
        ].join("\n"),
        "Africa/Cairo",
      ),
      "Africa/Cairo",
    );
    for (const iso of ["2026-12-19T08:00:05Z", "2026-12-19T08:20:00Z"]) {
      expect(failed.label("192.168.56.101", at(iso))).toEqual({
        kept: false,
        reason: "failed_session",
      });
    }
    // Inside the failed row's tail, the real attack still labels without an overlap.
    expect(failed.label("192.168.56.101", at("2026-12-19T08:35:00Z"))).toMatchObject({
      kept: true,
      label: "port_scan",
    });
  });

  it("drops IPs that the notes never mention", () => {
    expect(label("9.9.9.9", "2026-12-19T08:00:00Z")).toEqual({
      kept: false,
      reason: "ip_not_in_notes",
    });
  });
});
