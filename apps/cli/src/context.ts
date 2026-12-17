import { hostname as osHostname, platform, release } from "node:os";

import type { Command } from "commander";
import type { z } from "zod";

import packageJson from "../package.json" with { type: "json" };
import { DEFAULT_API_URL, normalizeApiUrl, readCredentials } from "./config.js";
import { CliError, ExitCode, usageError } from "./errors.js";
import { ApiClient, type FetchLike } from "./http.js";

export const CLI_VERSION: string = packageJson.version;

/** Everything the CLI touches outside its own code, injectable for tests. */
export interface CliDeps {
  readonly fetch: FetchLike;
  readonly env: Record<string, string | undefined>;
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  /** Resolves once stdout can take more data, so large streams don't pile up in memory. */
  readonly drainStdout: () => Promise<void>;
  readonly configDir: string;
  readonly isTTY: boolean;
  /** Whether stderr is a terminal; progress lines are only drawn there. */
  readonly stderrIsTTY: boolean;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
  readonly openBrowser: (url: string) => Promise<boolean>;
  readonly hostname: () => string;
  readonly osInfo: () => string;
}

export const nodeOsInfo = (): string => `${platform()} ${release()}`;
export const nodeHostname = (): string => osHostname();

export interface GlobalOptions {
  readonly json?: boolean;
  readonly apiUrl?: string;
  readonly token?: string;
}

export type TokenSource = "flag" | "env" | "stored";

export interface CommandContext {
  readonly deps: CliDeps;
  readonly json: boolean;
  readonly apiUrl: string;
  readonly token: string | null;
  readonly tokenSource: TokenSource | null;
  readonly api: ApiClient;
  /** Prints `data` as JSON with --json, otherwise the human rendering. */
  print<T>(data: T, human: (data: T) => string): void;
  /** Progress/info text for humans; always stderr so stdout stays parseable. */
  info(text: string): void;
}

export async function createContext(command: Command, deps: CliDeps): Promise<CommandContext> {
  const globals = command.optsWithGlobals<GlobalOptions>();
  const json = Boolean(globals.json);
  const stored = await readCredentials(deps.configDir);

  const apiUrl = normalizeApiUrl(
    globals.apiUrl ?? deps.env.CYBERLEDGER_API_URL ?? stored?.apiUrl ?? DEFAULT_API_URL,
  );
  try {
    const parsed = new URL(apiUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") throw new Error("protocol");
  } catch {
    throw usageError(`Invalid API URL: ${apiUrl}`, "Pass an http(s) URL to --api-url.");
  }

  // A stored token is only ever sent to the API it was issued by.
  let token: string | null = null;
  let tokenSource: TokenSource | null = null;
  if (globals.token) {
    token = globals.token.trim();
    tokenSource = "flag";
  } else if (deps.env.CYBERLEDGER_TOKEN?.trim()) {
    token = deps.env.CYBERLEDGER_TOKEN.trim();
    tokenSource = "env";
  } else if (stored && normalizeApiUrl(stored.apiUrl) === apiUrl) {
    token = stored.token;
    tokenSource = "stored";
  }

  const api = new ApiClient({
    apiUrl,
    token,
    fetch: deps.fetch,
    userAgent: `cyberledger-cli/${CLI_VERSION}`,
  });

  return {
    deps,
    json,
    apiUrl,
    token,
    tokenSource,
    api,
    print(data, human) {
      deps.stdout(json ? `${JSON.stringify(data, null, 2)}\n` : `${human(data)}\n`);
    },
    info(text) {
      deps.stderr(`${text}\n`);
    },
  };
}

/** Validates CLI input with a contracts schema; maps zod issues back onto flag names. */
export function validate<T>(
  schema: z.ZodType<T>,
  input: unknown,
  flagNames: Record<string, string> = {},
): T {
  const parsed = schema.safeParse(input);
  if (parsed.success) return parsed.data;
  const issues = parsed.error.issues.map((issue) => {
    const key = issue.path.map(String).join(".");
    const flag = flagNames[key] ?? (key ? `--${key.replaceAll("_", "-")}` : "input");
    return { flag, message: issue.message };
  });
  throw usageError(
    issues.map((issue) => `${issue.flag}: ${issue.message}`).join("; "),
    "See `--help` for accepted values.",
    issues,
  );
}

/** Destructive actions refuse to run unless --yes was passed. Never prompts. */
export function requireYes(options: { yes?: boolean }, action: string): void {
  if (!options.yes) {
    throw new CliError(`Refusing to ${action} without --yes`, {
      code: "confirmation_required",
      exitCode: ExitCode.USAGE,
      hint: "Re-run with --yes to confirm. This action cannot be undone.",
    });
  }
}

export function parseIntFlag(value: string): number {
  return /^-?\d+$/.test(value.trim()) ? Number(value) : Number.NaN;
}

export function parseOnOff(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (["on", "true", "yes", "1", "enabled"].includes(normalized)) return true;
  if (["off", "false", "no", "0", "disabled"].includes(normalized)) return false;
  throw usageError(`Expected on or off, got "${value}"`);
}

export function parseJsonFlag(flag: string, value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    throw usageError(
      `${flag} must be valid JSON`,
      `Example: ${flag} '{"ignorePaths":["/health"]}'`,
    );
  }
}

export type ActionHandler = (
  ctx: CommandContext,
  args: string[],
  options: Record<string, unknown>,
) => Promise<void>;

/** Adapts commander's `(...args, options, command)` action signature to a context-aware handler. */
export function action(deps: CliDeps, handler: ActionHandler) {
  return async (...raw: unknown[]): Promise<void> => {
    const command = raw[raw.length - 1] as Command;
    const options = raw[raw.length - 2] as Record<string, unknown>;
    const args = raw.slice(0, -2) as string[];
    await handler(await createContext(command, deps), args, options);
  };
}

export function examples(lines: readonly string[]): string {
  return `\nExamples:\n${lines.map((line) => `  $ ${line}`).join("\n")}\n`;
}
