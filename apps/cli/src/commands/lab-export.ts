import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { type LabTrainingLine, LabTrainingLineSchema } from "@cyberledger/contracts";
import { type Command, Option } from "commander";

import { action, type CliDeps, type CommandContext, examples } from "../context.js";
import { CliError, ExitCode, usageError } from "../errors.js";
import { DROP_REASONS, type DropReason, Labeller, localDay, parseNotes } from "./lab-notes.js";
import {
  csvField,
  EXPORT_FORMATS,
  type ExportFormat,
  fileSink,
  parseTimeFlag,
  RETRY_DELAYS_MS,
  type Sink,
  stdoutSink,
} from "./logs-export.js";

export const TRAINING_ROWS_PATH = "/api/v1/lab/training-rows";
/** Columns before the features. None of them is a model input. */
export const ID_COLUMNS = ["ip", "ts", "session_id", "label", "rule_score"] as const;

interface LabExportOptions {
  since: string;
  until?: string;
  notes: string;
  tz?: string;
  out: string;
  format?: ExportFormat;
  featuresOut?: string;
  force?: boolean;
}

export interface LabExportSummary {
  rows: number;
  file: string;
  format: ExportFormat;
  featuresFile: string | null;
  features: string[];
  since: string;
  until: string;
  /** First and last kept snapshot times, or null when nothing was kept. */
  firstTs: string | null;
  lastTs: string | null;
  rowsPerLabel: Record<string, number>;
  /** Distinct sessions with at least one row, per label, per day (in --tz, else UTC). */
  sessionsPerLabelPerDay: Record<string, Record<string, number>>;
  dropped: Record<DropReason, number>;
  /** Distinct IPs whose snapshots were dropped because notes.csv never mentions them. */
  ipsNotInNotes: number;
  /** Snapshots the server sent before labelling. */
  snapshots: number;
}

/** A row as written: identity columns, then features in `features.json` order. */
interface LabelledRow {
  readonly ip: string;
  readonly ts: string;
  readonly session_id: string;
  readonly label: string;
  readonly rule_score: number;
  readonly features: Record<string, number>;
}

function csvLine(row: LabelledRow, features: readonly string[]): string {
  const cells = [
    csvField(row.ip),
    csvField(row.ts),
    csvField(row.session_id),
    csvField(row.label),
    String(row.rule_score),
    ...features.map((name) => String(row.features[name] ?? "")),
  ];
  return `${cells.join(",")}\n`;
}

function jsonLine(row: LabelledRow, features: readonly string[]): string {
  const { features: values, ...ids } = row;
  return `${JSON.stringify({ ...ids, ...Object.fromEntries(features.map((n) => [n, values[n]])) })}\n`;
}

/** The stream broke before its `end` line; safe to resume. */
class TruncatedStreamError extends Error {}

/** NDJSON lines of a response body, validated one at a time; never buffers the whole body. */
async function* readLines(response: Response): AsyncGenerator<LabTrainingLine> {
  if (!response.body) throw new TruncatedStreamError("empty response body");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    let chunk: Awaited<ReturnType<typeof reader.read>>;
    try {
      chunk = await reader.read();
    } catch (error: unknown) {
      throw new TruncatedStreamError(error instanceof Error ? error.message : String(error));
    }
    buffer += chunk.done ? decoder.decode() : decoder.decode(chunk.value, { stream: true });
    let newline = buffer.indexOf("\n");
    while (newline >= 0) {
      const text = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (text) yield parseLine(text);
      newline = buffer.indexOf("\n");
    }
    if (chunk.done) {
      if (buffer.trim()) yield parseLine(buffer.trim());
      return;
    }
  }
}

function parseLine(text: string): LabTrainingLine {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new TruncatedStreamError("a line of the stream is not valid JSON");
  }
  const parsed = LabTrainingLineSchema.safeParse(value);
  if (!parsed.success) {
    throw new CliError(`Unexpected line from GET ${TRAINING_ROWS_PATH}`, {
      code: "unexpected_response",
      exitCode: ExitCode.ERROR,
      details: parsed.error.issues.slice(0, 5).map((issue) => ({
        path: issue.path.join("."),
        message: issue.message,
      })),
      hint: "This CLI version may be older than the API; upgrade with `npm i -g @cyberledger/cli@latest`.",
    });
  }
  return parsed.data;
}

async function exportTrainingTable(ctx: CommandContext, options: LabExportOptions): Promise<void> {
  const now = ctx.deps.now();
  const since = parseTimeFlag("--since", options.since, now);
  const until =
    options.until === undefined ? new Date(now) : parseTimeFlag("--until", options.until, now);
  if (since.getTime() >= until.getTime()) {
    throw usageError(
      `Empty time range: --since ${since.toISOString()} is not before --until ${until.toISOString()}`,
      "Pass an earlier --since (e.g. 24h) or a later --until.",
    );
  }

  let notesText: string;
  try {
    notesText = await readFile(resolve(options.notes), "utf8");
  } catch (error: unknown) {
    const reason = error instanceof Error ? error.message : String(error);
    throw usageError(`Cannot read --notes ${options.notes}: ${reason}`);
  }
  const notes = parseNotes(notesText, options.tz);
  const tz = options.tz ?? "UTC";
  const labeller = new Labeller(notes, tz);

  const toStdout = options.out === "-";
  const format: ExportFormat =
    options.format ?? (options.out.toLowerCase().endsWith(".csv") ? "csv" : "jsonl");
  const file = toStdout ? "-" : resolve(options.out);
  const featuresFile = options.featuresOut ? resolve(options.featuresOut) : null;
  if (featuresFile !== null && featuresFile === file) {
    throw usageError("--features-out must differ from --out");
  }
  const write = format === "csv" ? csvLine : jsonLine;

  const showProgress = ctx.deps.stderrIsTTY;
  const progress = (text: string) => {
    if (showProgress) ctx.deps.stderr(`\r\x1b[K${text}`);
  };

  const sink: Sink = toStdout ? stdoutSink(ctx.deps) : await fileSink(file, Boolean(options.force));
  const featuresSink: Sink | null = featuresFile
    ? await fileSink(featuresFile, Boolean(options.force)).catch(async (error: unknown) => {
        await sink.discard();
        throw error;
      })
    : null;

  const summary: LabExportSummary = {
    rows: 0,
    file,
    format,
    featuresFile,
    features: [],
    since: since.toISOString(),
    until: until.toISOString(),
    firstTs: null,
    lastTs: null,
    rowsPerLabel: {},
    sessionsPerLabelPerDay: {},
    dropped: Object.fromEntries(DROP_REASONS.map((reason) => [reason, 0])) as Record<
      DropReason,
      number
    >,
    ipsNotInNotes: 0,
    snapshots: 0,
  };
  const unknownIps = new Set<string>();
  const sessionsSeen = new Set<string>();
  let features: string[] | null = null;

  /**
   * Rows of the snapshot time being received. They are labelled, counted and written only once
   * a later time (or the `end` line) arrives, so a broken stream can be resumed from `heldTs`
   * without writing or counting any row twice.
   */
  type RowLine = Extract<LabTrainingLine, { type: "row" }>;
  let held: RowLine[] = [];
  let heldTs: string | null = null;
  /** Retries since the last progress; indexes `RETRY_DELAYS_MS`. */
  let attempt = 0;

  const label = (line: RowLine): LabelledRow | null => {
    summary.snapshots += 1;
    const result = labeller.label(line.ip, Date.parse(line.ts));
    if (!result.kept) {
      summary.dropped[result.reason] += 1;
      if (result.reason === "ip_not_in_notes") unknownIps.add(line.ip);
      return null;
    }
    return {
      ip: line.ip,
      ts: line.ts,
      session_id: result.sessionId,
      label: result.label,
      rule_score: line.ruleScore,
      features: line.features,
    };
  };

  const flush = async () => {
    const columns = features;
    if (held.length === 0 || !columns) return;
    const kept = held.map(label).filter((row): row is LabelledRow => row !== null);
    held = [];
    heldTs = null;
    if (kept.length > 0) await sink.write(kept.map((row) => write(row, columns)).join(""));
    for (const row of kept) {
      summary.rows += 1;
      summary.rowsPerLabel[row.label] = (summary.rowsPerLabel[row.label] ?? 0) + 1;
      const day = localDay(Date.parse(row.ts), tz);
      const sessionKey = `${row.label}\u0000${day}\u0000${row.session_id}`;
      if (!sessionsSeen.has(sessionKey)) {
        sessionsSeen.add(sessionKey);
        const perDay = (summary.sessionsPerLabelPerDay[row.label] ??= {});
        perDay[day] = (perDay[day] ?? 0) + 1;
      }
      summary.firstTs ??= row.ts;
      summary.lastTs = row.ts;
    }
  };

  /** Reads one response; returns where to continue, or null when the export is complete. */
  const readResponse = async (requestSince: string): Promise<string | null> => {
    const response = await ctx.api.stream(
      TRAINING_ROWS_PATH,
      { since: requestSince, until: summary.until },
      "application/x-ndjson",
    );
    let sawMeta = false;
    for await (const line of readLines(response)) {
      if (line.type === "meta") {
        if (features && features.join(",") !== line.features.join(",")) {
          throw new CliError("The feature columns changed between requests", {
            code: "unexpected_response",
            exitCode: ExitCode.ERROR,
            hint: "The API was redeployed during the export; run it again.",
          });
        }
        if (!features) {
          features = [...line.features];
          summary.features = features;
          if (format === "csv") {
            await sink.write(`${[...ID_COLUMNS, ...features].map(csvField).join(",")}\n`);
          }
        }
        sawMeta = true;
      } else if (!sawMeta) {
        throw new TruncatedStreamError("the stream did not start with a meta line");
      } else if (line.type === "row") {
        if (line.ts !== heldTs) {
          if (heldTs !== null) attempt = 0; // a whole snapshot time arrived: real progress
          await flush();
          heldTs = line.ts;
        }
        held.push(line);
        if ((summary.snapshots + held.length) % 1000 === 0) {
          progress(
            `Received ${(summary.snapshots + held.length).toLocaleString("en-US")} snapshots`,
          );
        }
      } else {
        await flush();
        if (line.complete) return null;
        if (!line.resumeSince) {
          throw new TruncatedStreamError("the stream ended without a resume point");
        }
        attempt = 0;
        return line.resumeSince;
      }
    }
    throw new TruncatedStreamError("the stream ended before its end line");
  };

  try {
    let requestSince: string | null = summary.since;
    while (requestSince !== null) {
      try {
        requestSince = await readResponse(requestSince);
      } catch (error: unknown) {
        const retryable =
          error instanceof TruncatedStreamError ||
          (error instanceof CliError && error.exitCode === ExitCode.UNAVAILABLE);
        const delay = RETRY_DELAYS_MS[attempt];
        if (!retryable || delay === undefined) {
          throw error instanceof TruncatedStreamError
            ? new CliError(`The training-rows stream broke: ${error.message}`, {
                code: "stream_interrupted",
                exitCode: ExitCode.UNAVAILABLE,
                hint: toStdout
                  ? "Retry the export; the rows already printed to stdout are incomplete."
                  : "Retry the export; nothing was written to --out.",
              })
            : error;
        }
        // The unfinished snapshot time is fetched again from its start.
        if (heldTs !== null) requestSince = heldTs;
        held = [];
        heldTs = null;
        attempt += 1;
        progress(`${error instanceof Error ? error.message : String(error)}; retrying`);
        await ctx.deps.sleep(delay);
      }
    }
    if (featuresSink) {
      await featuresSink.write(`${JSON.stringify(summary.features, null, 2)}\n`);
    }
    await sink.commit();
    await featuresSink?.commit();
  } catch (error: unknown) {
    if (showProgress) ctx.deps.stderr("\n");
    await sink.discard();
    await featuresSink?.discard();
    throw error;
  }
  if (showProgress) ctx.deps.stderr("\n");
  summary.ipsNotInNotes = unknownIps.size;

  const labels = Object.entries(summary.rowsPerLabel)
    .map(([label, count]) => `${label} ${count}`)
    .join(", ");
  const dropped = Object.entries(summary.dropped)
    .filter(([, count]) => count > 0)
    .map(([reason, count]) => `${reason} ${count}`)
    .join(", ");
  const human = [
    `Wrote ${summary.rows} training rows (${summary.since} to ${summary.until}) to ${toStdout ? "stdout" : file} as ${format}.`,
    `Labels: ${labels || "none"}.`,
    `Dropped ${summary.snapshots - summary.rows} of ${summary.snapshots} snapshots${dropped ? ` (${dropped})` : ""}; ${summary.ipsNotInNotes} IP(s) are not in the notes.`,
    ...(featuresFile ? [`Features (${summary.features.length}) written to ${featuresFile}.`] : []),
  ].join("\n");
  if (toStdout) {
    ctx.deps.stderr(ctx.json ? `${JSON.stringify(summary)}\n` : `${human}\n`);
  } else {
    ctx.print(summary, () => human);
  }
}

export function registerLabCommands(program: Command, deps: CliDeps): void {
  const lab = program
    .command("lab")
    .description("AI lab tooling: build the model training table from stored logs.");

  lab
    .command("export")
    .description(
      "Build the training table: per-IP profile snapshots replayed from stored logs, labelled from notes.csv.",
    )
    .requiredOption(
      "--since <when>",
      "start (on ingest time): duration back from now (24h, 7d) or ISO-8601",
    )
    .option("--until <when>", "end of the range, inclusive (same formats; default: now)")
    .requiredOption(
      "--notes <file>",
      "the cyber team's notes.csv (start,end,from_ip,label,tool_and_command,notes)",
    )
    .option(
      "--tz <zone>",
      "IANA time zone of the notes' local times, e.g. Africa/Cairo (required when notes has rows)",
    )
    .requiredOption("--out <file>", "file to write, or - for stdout")
    .addOption(
      new Option("--format <format>", "csv or jsonl (default: csv if --out ends in .csv)").choices([
        ...EXPORT_FORMATS,
      ]),
    )
    .option("--features-out <file>", "also write features.json: the feature names in order")
    .option("--force", "overwrite --out / --features-out if they exist")
    .addHelpText(
      "after",
      `${examples([
        "cyberledger-cli lab export --since 2026-12-19T00:00:00Z --notes notes.csv --tz Africa/Cairo --out train.csv --features-out features.json",
        "cyberledger-cli lab export --since 3d --notes notes.csv --tz Africa/Cairo --out train.jsonl --json",
      ])}
Labelling (client-side, from notes.csv):
  attack row (label not "normal")  labels its from_ip in [start, end + 60 min], session_id = hash of the row
  normal row                       labels its from_ip in [start, end] "normal", one session per row per day
  dropped                          IP not in notes, outside every attack window, outside its normal
                                   windows, inside two attack windows at once, or inside a failed
                                   session's window (notes "error: ...") (counted in the summary)
Columns: ${ID_COLUMNS.join(", ")}, then the features in features.json order. ip, ts, session_id and
rule_score are NOT model inputs. rule_score comes from the API's TypeScript fallback heuristic.
`,
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        await exportTrainingTable(ctx, options as unknown as LabExportOptions);
      }),
    );
}
