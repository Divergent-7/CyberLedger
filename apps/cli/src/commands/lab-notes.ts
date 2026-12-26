/**
 * `notes.csv` (the cyber team's session log) and the labelling rules of the training table.
 *
 * Columns: `start,end,from_ip,label,tool_and_command,notes`. `start` / `end` are local wall
 * times `YYYY-MM-DD HH:MM[:SS]` on the attacker's clock, with no time zone, so `--tz` says which.
 */
import { createHash } from "node:crypto";

import { IpSchema } from "@cyberledger/contracts";

import { usageError } from "../errors.js";

export const NOTES_COLUMNS = [
  "start",
  "end",
  "from_ip",
  "label",
  "tool_and_command",
  "notes",
] as const;

export const NORMAL_LABEL = "normal";
/** An attack's label also covers this long after its `end`. */
export const ATTACK_TAIL_MS = 60 * 60_000;

export const DROP_REASONS = [
  "failed_session",
  "ip_not_in_notes",
  "outside_attack_window",
  "outside_normal_window",
  "overlapping_attacks",
] as const;
export type DropReason = (typeof DROP_REASONS)[number];

export interface NotesRow {
  /** 1-based line number in the file, for error messages. */
  readonly line: number;
  readonly startMs: number;
  readonly endMs: number;
  readonly ip: string;
  readonly label: string;
  readonly sessionId: string;
  /** An attack row whose `notes` starts with `error:`: the runner's tool never ran. */
  readonly failed: boolean;
}

/** RFC 4180 CSV: quoted fields may hold commas, doubled quotes and line breaks. */
export function parseCsv(text: string): string[][] {
  const records: string[][] = [];
  let record: string[] = [];
  let field = "";
  let quoted = false;
  const input = text.startsWith("\uFEFF") ? text.slice(1) : text;
  for (let i = 0; i < input.length; i += 1) {
    const char = input[i];
    if (quoted) {
      if (char === '"' && input[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (char === '"') {
        quoted = false;
      } else {
        field += char;
      }
    } else if (char === '"' && field === "") {
      quoted = true;
    } else if (char === ",") {
      record.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && input[i + 1] === "\n") i += 1;
      record.push(field);
      records.push(record);
      record = [];
      field = "";
    } else {
      field += char;
    }
  }
  if (quoted) throw usageError("notes.csv: a quoted field is never closed");
  if (field !== "" || record.length > 0) {
    record.push(field);
    records.push(record);
  }
  return records.filter((r) => !(r.length === 1 && r[0]?.trim() === ""));
}

/** Throws a usage error unless `tz` is an IANA time zone this runtime knows. */
export function assertTimeZone(tz: string): void {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
  } catch {
    throw usageError(
      `--tz: unknown time zone "${tz}"`,
      "Use an IANA name such as Africa/Cairo, Europe/London or UTC.",
    );
  }
}

/** Offset of `tz` from UTC at instant `ms`, in ms (Cairo in winter: +2 h). */
function zoneOffsetMs(tz: string, ms: number): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    hourCycle: "h23",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).formatToParts(new Date(ms));
  const get = (type: string) => Number(parts.find((part) => part.type === type)?.value);
  const asUtc = Date.UTC(
    get("year"),
    get("month") - 1,
    get("day"),
    get("hour"),
    get("minute"),
    get("second"),
  );
  return asUtc - Math.floor(ms / 1000) * 1000;
}

const LOCAL_TIME = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?$/;

/** `YYYY-MM-DD HH:MM[:SS]` wall time in `tz` → UTC epoch ms, or null if malformed. */
export function parseLocalTime(text: string, tz: string): number | null {
  const match = LOCAL_TIME.exec(text.trim());
  if (!match) return null;
  const [, y, mo, d, h, mi, s] = match.map((part) => Number(part ?? 0)) as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const wall = Date.UTC(y, mo - 1, d, h, mi, s);
  const check = new Date(wall);
  if (check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) {
    return null;
  }
  // Two passes settle the offset across a DST change.
  let utc = wall - zoneOffsetMs(tz, wall);
  utc = wall - zoneOffsetMs(tz, utc);
  return utc;
}

/** The calendar day of `ms` in `tz`, as `YYYY-MM-DD`. */
export function localDay(ms: number, tz: string): string {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: tz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date(ms));
}

function stableId(parts: readonly string[]): string {
  return createHash("sha256").update(parts.join("\u001f")).digest("hex").slice(0, 16);
}

/**
 * Parses notes.csv. `tz` is required as soon as there is a data row. Labels are lower-cased;
 * an attack row's `session_id` hashes the whole row, so it is stable across exports.
 */
export function parseNotes(text: string, tz: string | undefined): NotesRow[] {
  const records = parseCsv(text);
  const [header, ...data] = records;
  const names = header?.map((name) => name.trim().toLowerCase()) ?? [];
  const index = Object.fromEntries(NOTES_COLUMNS.map((column) => [column, names.indexOf(column)]));
  const missing = NOTES_COLUMNS.filter((column) => index[column] === -1);
  if (!header || missing.length > 0) {
    throw usageError(
      `notes.csv: missing column(s) ${missing.join(", ")}`,
      `The header must be: ${NOTES_COLUMNS.join(",")}`,
    );
  }
  if (data.length === 0) return [];
  if (!tz) {
    throw usageError(
      "--tz is required: notes.csv times have no time zone",
      "Pass the attacker machine's zone, e.g. --tz Africa/Cairo.",
    );
  }
  assertTimeZone(tz);

  return data.map((record, i) => {
    const line = i + 2;
    const get = (column: (typeof NOTES_COLUMNS)[number]) =>
      (record[index[column] ?? -1] ?? "").trim();
    const fail = (message: string) =>
      usageError(
        `notes.csv line ${line}: ${message}`,
        "Times are local `YYYY-MM-DD HH:MM` or `YYYY-MM-DD HH:MM:SS`.",
      );

    const startMs = parseLocalTime(get("start"), tz);
    const endMs = parseLocalTime(get("end"), tz);
    if (startMs === null) throw fail(`bad start "${get("start")}"`);
    if (endMs === null) throw fail(`bad end "${get("end")}"`);
    if (endMs < startMs) throw fail("end is before start");
    const ip = get("from_ip").toLowerCase();
    if (!IpSchema.safeParse(ip).success) throw fail(`bad from_ip "${get("from_ip")}"`);
    const label = get("label").toLowerCase();
    if (!label) throw fail("empty label");
    return {
      line,
      startMs,
      endMs,
      ip,
      label,
      sessionId: stableId(["attack", ...NOTES_COLUMNS.map(get)]),
      failed: label !== NORMAL_LABEL && /^error:/i.test(get("notes")),
    };
  });
}

export type LabelResult =
  | { readonly kept: true; readonly label: string; readonly sessionId: string }
  | { readonly kept: false; readonly reason: DropReason };

/** Applies the labelling rules to snapshots; build once per export. */
export class Labeller {
  private readonly attacks = new Map<string, NotesRow[]>();
  private readonly normals = new Map<string, NotesRow[]>();

  constructor(
    notes: readonly NotesRow[],
    private readonly tz: string,
  ) {
    for (const row of notes) {
      const into = row.label === NORMAL_LABEL ? this.normals : this.attacks;
      const list = into.get(row.ip) ?? [];
      list.push(row);
      into.set(row.ip, list);
    }
  }

  /**
   * - An attack row labels its IP's snapshots in `[start, end + 60 min]`; two such windows
   *   covering one snapshot drop it (`overlapping_attacks`).
   * - Otherwise a failed attack row (notes `error: ...`) covering it in that window drops it
   *   (`failed_session`); a failed row never labels or overlaps.
   * - Otherwise a `normal` row covering `[start, end]` labels it `normal`, one session per row
   *   per local day. Per row, not per IP: block mode reuses an address for another person
   *   the same day, 70 minutes after its last session.
   * - Otherwise it is dropped: `outside_attack_window` if the IP has attack rows,
   *   `outside_normal_window` if it has only normal rows, `ip_not_in_notes` if it has none.
   */
  label(ip: string, tsMs: number): LabelResult {
    const key = ip.toLowerCase();
    const attacks = this.attacks.get(key) ?? [];
    const normals = this.normals.get(key) ?? [];
    if (attacks.length === 0 && normals.length === 0) {
      return { kept: false, reason: "ip_not_in_notes" };
    }
    const covering = attacks.filter(
      (row) => tsMs >= row.startMs && tsMs <= row.endMs + ATTACK_TAIL_MS,
    );
    const ran = covering.filter((row) => !row.failed);
    if (ran.length > 1) return { kept: false, reason: "overlapping_attacks" };
    const [attack] = ran;
    if (attack) return { kept: true, label: attack.label, sessionId: attack.sessionId };
    if (covering.length > 0) return { kept: false, reason: "failed_session" };
    const normal = normals.find((row) => tsMs >= row.startMs && tsMs <= row.endMs);
    if (normal) {
      const day = localDay(tsMs, this.tz);
      return {
        kept: true,
        label: NORMAL_LABEL,
        sessionId: stableId(["normal", normal.sessionId, day]),
      };
    }
    return {
      kept: false,
      reason: attacks.length > 0 ? "outside_attack_window" : "outside_normal_window",
    };
  }
}
