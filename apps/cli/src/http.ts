import type { z } from "zod";

import { CliError, ExitCode } from "./errors.js";

/** The slice of `fetch` the CLI uses; the test seam for HTTP. */
export type FetchLike = (input: URL, init: RequestInit) => Promise<Response>;

export type HttpMethod = "GET" | "POST" | "PATCH" | "DELETE";
export type QueryParams = Record<string, string | number | undefined>;

export interface RequestOptions<T> {
  readonly schema: z.ZodType<T>;
  readonly query?: QueryParams;
  readonly body?: unknown;
  /** Send the bearer token. Defaults to true; fails fast when no token is configured. */
  readonly auth?: boolean;
}

export interface ApiClientOptions {
  readonly apiUrl: string;
  readonly token: string | null;
  readonly fetch: FetchLike;
  readonly userAgent: string;
}

const LOGIN_HINT =
  "Run `cyberledger-cli login` (browser) or `cyberledger-cli login --token <token>`, or set CYBERLEDGER_TOKEN.";

interface ErrorBody {
  message?: unknown;
  error?: unknown;
  issues?: unknown;
}

function stringify(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

function extractMessage(body: ErrorBody | null, fallback: string): string {
  if (body) {
    if (Array.isArray(body.issues) && body.issues.length > 0) {
      return body.issues
        .map((issue: { path?: unknown; message?: unknown }) =>
          typeof issue.path === "string" && issue.path
            ? `${issue.path}: ${stringify(issue.message)}`
            : stringify(issue.message),
        )
        .join("; ");
    }
    if (typeof body.message === "string" && body.message.trim()) return body.message;
    if (Array.isArray(body.message)) return body.message.map(stringify).join("; ");
    if (typeof body.error === "string" && body.error.trim()) return body.error;
  }
  return fallback;
}

export function errorForStatus(status: number, message: string, details?: unknown): CliError {
  if (status === 401) {
    return new CliError(message, {
      code: "unauthenticated",
      exitCode: ExitCode.AUTH,
      status,
      hint: `Your token is missing, expired, or revoked. ${LOGIN_HINT}`,
    });
  }
  if (status === 403) {
    const readOnly = /read-only/i.test(message);
    return new CliError(message, {
      code: readOnly ? "read_only_token" : "forbidden",
      exitCode: ExitCode.AUTH,
      status,
      hint: readOnly
        ? "Use a write-scoped token: `cyberledger-cli tokens create --name <name> --scope write` (with a write token or from the dashboard)."
        : "Your role in this organization does not allow this action; ask an owner or admin.",
    });
  }
  if (status === 404) {
    return new CliError(message, {
      code: "not_found",
      exitCode: ExitCode.NOT_FOUND,
      status,
      hint: "Check the id; list resources with the matching `list` command.",
    });
  }
  if (status === 409) {
    return new CliError(message, { code: "conflict", exitCode: ExitCode.CONFLICT, status });
  }
  if (status === 400 || status === 422) {
    return new CliError(message, {
      code: "invalid_input",
      exitCode: ExitCode.USAGE,
      status,
      details,
      hint: "Fix the flagged values; see `--help` for accepted formats.",
    });
  }
  if (status === 429) {
    return new CliError(message, {
      code: "rate_limited",
      exitCode: ExitCode.UNAVAILABLE,
      status,
      hint: "Rate limited; wait a minute and retry.",
    });
  }
  if (status >= 500) {
    return new CliError(message, {
      code: "server_error",
      exitCode: ExitCode.UNAVAILABLE,
      status,
      hint: "The CyberLedger API is having trouble; retry shortly.",
    });
  }
  return new CliError(message, { code: "http_error", exitCode: ExitCode.ERROR, status });
}

/** Thin fetch wrapper: every response is validated against a @cyberledger/contracts schema. */
export class ApiClient {
  constructor(private readonly options: ApiClientOptions) {}

  async request<T>(method: HttpMethod, path: string, init: RequestOptions<T>): Promise<T> {
    const response = await this.send(method, path, init, "application/json");
    let text: string;
    try {
      text = await response.text();
    } catch (error: unknown) {
      throw this.networkError(error);
    }
    let payload: unknown = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = null;
      }
    }

    const parsed = init.schema.safeParse(payload);
    if (!parsed.success) {
      throw new CliError(`Unexpected response from ${method} ${path}`, {
        code: "unexpected_response",
        exitCode: ExitCode.ERROR,
        status: response.status,
        details: parsed.error.issues.slice(0, 5).map((issue) => ({
          path: issue.path.join("."),
          message: issue.message,
        })),
        hint: "This CLI version may be older than the API; upgrade with `npm i -g @cyberledger/cli@latest`.",
      });
    }
    return parsed.data;
  }

  /**
   * A GET whose successful body is a stream (e.g. NDJSON). Errors are mapped exactly like
   * `request`; the caller reads and validates the body itself.
   */
  async stream(path: string, query: QueryParams, accept: string): Promise<Response> {
    return this.send("GET", path, { query }, accept);
  }

  /** Sends one request; resolves to the response only when it is 2xx. */
  private async send(
    method: HttpMethod,
    path: string,
    init: { readonly query?: QueryParams; readonly body?: unknown; readonly auth?: boolean },
    accept: string,
  ): Promise<Response> {
    const url = new URL(`${this.options.apiUrl}${path}`);
    for (const [key, value] of Object.entries(init.query ?? {})) {
      if (value !== undefined && value !== "") {
        url.searchParams.set(key, String(value));
      }
    }

    const headers: Record<string, string> = {
      Accept: accept,
      "User-Agent": this.options.userAgent,
    };
    if (init.auth !== false) {
      if (!this.options.token) {
        throw new CliError("Not logged in", {
          code: "not_logged_in",
          exitCode: ExitCode.AUTH,
          hint: LOGIN_HINT,
        });
      }
      headers.Authorization = `Bearer ${this.options.token}`;
    }
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    let response: Response;
    try {
      response = await this.options.fetch(url, {
        method,
        headers,
        body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      });
    } catch (error: unknown) {
      throw this.networkError(error);
    }

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      let payload: unknown = null;
      try {
        payload = text ? JSON.parse(text) : null;
      } catch {
        payload = null;
      }
      const body = payload && typeof payload === "object" ? (payload as ErrorBody) : null;
      const message = extractMessage(body, response.statusText || `HTTP ${response.status}`);
      throw errorForStatus(response.status, message, body?.issues);
    }
    return response;
  }

  private networkError(error: unknown): CliError {
    const reason = error instanceof Error ? error.message : String(error);
    return new CliError(`Could not reach ${this.options.apiUrl}: ${reason}`, {
      code: "network_error",
      exitCode: ExitCode.UNAVAILABLE,
      hint: "Check your network and --api-url / CYBERLEDGER_API_URL.",
    });
  }
}
