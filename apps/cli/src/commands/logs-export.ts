import { randomUUID } from "node:crypto";
import { type FileHandle, open, rename, stat, unlink } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";

import {
  ApiLogsResponseSchema,
  type ApiNormalizedLog,
  ListLogsQuerySchema,
  LOGS_MAX_PAGE_SIZE,
  LogSourceLayerSchema,
} from "@cyberledger/contracts";
import { type Command, Option } from "commander";

import { action, type CliDeps, type CommandContext, examples, validate } from "../context.js";
import { CliError, ExitCode, usageError } from "../errors.js";
import type { QueryParams } from "../http.js";

export const EXPORT_FORMATS = ["csv", "jsonl"] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

/** CSV column order: the normalized log fields, exactly as the API names them. Stable. */
export const LOG_EXPORT_COLUMNS = [
  "id",
  "organizationId",
  "hostId",
  "incidentId",
  "timestamp",
  "ingestedAt",
  "sourceLayer",
  "serviceName",
  "srcIp",
  "srcPort",
  "dstIp",
  "dstPort",
  "username",
  "httpMethod",
  "endpoint",
  "statusCode",
  "action",
  "outcome",
  "severityInitial",
  "rawMessage",
  "rawData",
] as const satisfies readonly (keyof ApiNormalizedLog)[];

/** Delays before each retry of a rate-limited, 5xx, or network-failed page request. */
export const RETRY_DELAYS_MS = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000] as const;

const DURATION_UNITS_MS: Record<string, number> = {
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
};

/**
 * Parses `--since` / `--until`: a duration back from `now` (`90m`, `24h`, `7d`) or an ISO-8601
 * timestamp (`2026-12-17T08:00:00Z`, or a `2026-12-17` date at UTC midnight).
 */
export function parseTimeFlag(flag: string, value: string, now: number): Date {
  const text = value.trim();
  const duration = /^(\d+)\s*([smhdw])$/i.exec(text);
  if (duration) {
    const [, amount = "", unit = ""] = duration;
    return new Date(now - Number(amount) * (DURATION_UNITS_MS[unit.toLowerCase()] ?? 0));
  }
  if (/^\d{4}-\d{2}-\d{2}/.test(text)) {
    const parsed = Date.parse(text);
    if (!Number.isNaN(parsed)) return new Date(parsed);
  }
  throw usageError(
    `${flag}: expected a duration like 24h or 7d, or an ISO-8601 timestamp, got "${value}"`,
    `Examples: ${flag} 24h, ${flag} 2026-12-17T08:00:00Z`,
  );
}

/** Quotes a CSV field when it holds a comma, quote, or line break (RFC 4180). */
export function csvField(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") return csvField(JSON.stringify(value));
  return csvField(String(value as string | number | boolean));
}

export function csvHeader(): string {
  return `${LOG_EXPORT_COLUMNS.join(",")}\n`;
}

export function csvRow(log: ApiNormalizedLog): string {
  return `${LOG_EXPORT_COLUMNS.map((column) => csvCell(log[column])).join(",")}\n`;
}

export function jsonlRow(log: ApiNormalizedLog): string {
  return `${JSON.stringify(log)}\n`;
}

/** Where the rows go: stdout, or a temp file that only becomes `--out` on success. */
export interface Sink {
  write(text: string): Promise<void>;
  /** Makes the output visible under its final name. */
  commit(): Promise<void>;
  /** Removes any partial output. Safe to call after `commit()` or more than once. */
  discard(): Promise<void>;
}

export function stdoutSink(deps: CliDeps): Sink {
  return {
    async write(text) {
      deps.stdout(text);
      await deps.drainStdout();
    },
    commit: () => Promise.resolve(),
    discard: () => Promise.resolve(),
  };
}

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

function outputExistsError(path: string): CliError {
  return new CliError(`Output file already exists: ${path}`, {
    code: "output_exists",
    exitCode: ExitCode.USAGE,
    hint: "Pass --force to overwrite it, or choose another --out path.",
  });
}

export async function fileSink(path: string, force: boolean): Promise<Sink> {
  if (!force && (await exists(path))) throw outputExistsError(path);
  const directory = dirname(path);
  // Hidden and suffixed `.partial`, so an interrupted run never looks like a finished export.
  const tempPath = join(directory, `.${basename(path)}.${randomUUID().slice(0, 8)}.partial`);
  let handle: FileHandle;
  try {
    handle = await open(tempPath, "wx");
  } catch (error: unknown) {
    const reason = error instanceof Error ? error.message : String(error);
    throw usageError(
      `Cannot write to ${directory}: ${reason}`,
      "Check that the --out directory exists and is writable.",
    );
  }
  let isOpen = true;
  const close = async () => {
    if (isOpen) {
      isOpen = false;
      await handle.close();
    }
  };
  let committed = false;
  return {
    async write(text) {
      await handle.write(text);
    },
    async commit() {
      await close();
      // Re-checked here: the file may have appeared while the export ran.
      if (!force && (await exists(path))) throw outputExistsError(path);
      await rename(tempPath, path);
      committed = true;
    },
    async discard() {
      await close().catch(() => undefined);
      if (!committed) await unlink(tempPath).catch(() => undefined);
    },
  };
}

interface ExportOptions {
  since: string;
  until?: string;
  srcIp?: string;
  layer?: string;
  format?: ExportFormat;
  out: string;
  force?: boolean;
  pageSize?: string;
}

export interface ExportSummary {
  rows: number;
  file: string;
  format: ExportFormat;
  since: string;
  until: string;
}

async function fetchPage(ctx: CommandContext, query: QueryParams, progress: (t: string) => void) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await ctx.api.request("GET", "/api/v1/logs", {
        query,
        schema: ApiLogsResponseSchema,
      });
    } catch (error: unknown) {
      const delay = RETRY_DELAYS_MS[attempt];
      const retryable = error instanceof CliError && error.exitCode === ExitCode.UNAVAILABLE;
      if (!retryable || delay === undefined) throw error;
      progress(`${error.message}; retrying in ${delay / 1000}s`);
      await ctx.deps.sleep(delay);
    }
  }
}

async function exportLogs(ctx: CommandContext, options: ExportOptions): Promise<void> {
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

  const query: QueryParams = {
    from: since.toISOString(),
    to: until.toISOString(),
    src_ip: options.srcIp,
    source_layer: options.layer,
    limit: options.pageSize ?? LOGS_MAX_PAGE_SIZE,
  };
  validate(ListLogsQuerySchema, query, {
    from: "--since",
    to: "--until",
    src_ip: "--src-ip",
    source_layer: "--layer",
    limit: "--page-size",
  });

  const toStdout = options.out === "-";
  const format: ExportFormat =
    options.format ?? (options.out.toLowerCase().endsWith(".csv") ? "csv" : "jsonl");
  const file = toStdout ? "-" : resolve(options.out);
  const row = format === "csv" ? csvRow : jsonlRow;

  const showProgress = ctx.deps.stderrIsTTY;
  const progress = (text: string) => {
    if (showProgress) ctx.deps.stderr(`\r\x1b[K${text}`);
  };

  const sink = toStdout ? stdoutSink(ctx.deps) : await fileSink(file, Boolean(options.force));
  let rows = 0;
  try {
    if (format === "csv") await sink.write(csvHeader());
    let cursor: string | undefined;
    for (;;) {
      const page = await fetchPage(ctx, { ...query, cursor }, progress);
      if (page.nextCursor === undefined) {
        throw new CliError("The API did not return a nextCursor, so it cannot be paged reliably", {
          code: "unsupported_api",
          exitCode: ExitCode.ERROR,
          hint: `The API at ${ctx.apiUrl} is older than this CLI; use logs list with --offset instead.`,
        });
      }
      if (page.logs.length > 0) {
        await sink.write(page.logs.map(row).join(""));
        rows += page.logs.length;
      }
      progress(
        `Exported ${rows.toLocaleString("en-US")} of ~${page.total.toLocaleString("en-US")} logs`,
      );
      if (page.nextCursor === null) break;
      if (page.nextCursor === cursor || page.logs.length === 0) {
        throw new CliError("The API returned the same page twice; stopping to avoid a loop", {
          code: "unexpected_response",
          exitCode: ExitCode.ERROR,
        });
      }
      cursor = page.nextCursor;
    }
    await sink.commit();
  } catch (error: unknown) {
    if (showProgress) ctx.deps.stderr("\n");
    await sink.discard();
    throw error;
  }
  if (showProgress) ctx.deps.stderr("\n");

  const summary: ExportSummary = {
    rows,
    file,
    format,
    since: since.toISOString(),
    until: until.toISOString(),
  };
  const human = `Exported ${rows} logs (${summary.since} to ${summary.until}) to ${toStdout ? "stdout" : file} as ${format}.`;
  if (toStdout) {
    // stdout carries the rows; the summary must not corrupt them.
    ctx.deps.stderr(ctx.json ? `${JSON.stringify(summary)}\n` : `${human}\n`);
  } else {
    ctx.print(summary, () => human);
  }
}

export function registerLogsExportCommand(logs: Command, deps: CliDeps): void {
  logs
    .command("export")
    .description(
      "Download every normalized log in a time range to one CSV or JSONL file, newest first.",
    )
    .requiredOption(
      "--since <when>",
      "start of the range: duration back from now (24h, 7d) or ISO-8601",
    )
    .option("--until <when>", "end of the range, inclusive (same formats; default: now)")
    .option("--src-ip <ip>", "only logs from this source IP")
    .addOption(
      new Option("--layer <layer>", "only logs from this layer").choices([
        ...LogSourceLayerSchema.options,
      ]),
    )
    .addOption(
      new Option("--format <format>", "csv or jsonl (default: csv if --out ends in .csv)").choices([
        ...EXPORT_FORMATS,
      ]),
    )
    .requiredOption("--out <file>", "file to write, or - for stdout")
    .option("--force", "overwrite --out if it already exists")
    .option(
      "--page-size <n>",
      `rows per API request (1-${LOGS_MAX_PAGE_SIZE}, default ${LOGS_MAX_PAGE_SIZE})`,
    )
    .addHelpText(
      "after",
      `${examples([
        "cyberledger-cli logs export --since 7d --out lab-logs.csv",
        "cyberledger-cli logs export --since 2026-12-19T00:00:00Z --until 2026-12-20T00:00:00Z --layer nginx --out day.jsonl --json",
        "cyberledger-cli logs export --since 24h --src-ip 203.0.113.7 --format jsonl --out - | jq .rawMessage",
      ])}
The file is written to a hidden temp file next to --out and renamed only when every page has
been fetched, so a failed run never leaves a complete-looking file. Paging uses a stable
(timestamp, id) cursor, so logs ingested during the export never shift pages (no skipped or
duplicated rows). Progress goes to stderr only when it is a terminal.
CSV columns: ${LOG_EXPORT_COLUMNS.join(", ")} (rawData as a JSON string).
`,
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        await exportLogs(ctx, options as unknown as ExportOptions);
      }),
    );
}
