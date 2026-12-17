/**
 * Process exit codes. Stable: scripts and agents branch on these.
 */
export const ExitCode = {
  OK: 0,
  /** Unexpected failure, including an API response this CLI version cannot parse. */
  ERROR: 1,
  /** Bad flags or arguments, failed validation, or a destructive action without --yes. */
  USAGE: 2,
  /** Not logged in, invalid/expired token, or not allowed (401/403). */
  AUTH: 3,
  /** The resource does not exist in this organization (404). */
  NOT_FOUND: 4,
  /** The request conflicts with current state (409), e.g. blocking an allowlisted IP. */
  CONFLICT: 5,
  /** The API is unreachable, rate-limited, or returned a 5xx. Safe to retry. */
  UNAVAILABLE: 6,
} as const;
export type ExitCodeValue = (typeof ExitCode)[keyof typeof ExitCode];

export interface CliErrorOptions {
  readonly code: string;
  readonly exitCode: ExitCodeValue;
  readonly hint?: string;
  readonly status?: number;
  readonly details?: unknown;
}

/** An error with a stable machine-readable code, an exit code, and a hint on how to fix it. */
export class CliError extends Error {
  readonly code: string;
  readonly exitCode: ExitCodeValue;
  readonly hint: string | undefined;
  readonly status: number | undefined;
  readonly details: unknown;

  constructor(message: string, options: CliErrorOptions) {
    super(message);
    this.name = "CliError";
    this.code = options.code;
    this.exitCode = options.exitCode;
    this.hint = options.hint;
    this.status = options.status;
    this.details = options.details;
  }

  toJSON(): Record<string, unknown> {
    return {
      code: this.code,
      message: this.message,
      ...(this.hint ? { hint: this.hint } : {}),
      ...(this.status !== undefined ? { status: this.status } : {}),
      ...(this.details !== undefined ? { details: this.details } : {}),
    };
  }
}

export function usageError(message: string, hint?: string, details?: unknown): CliError {
  return new CliError(message, { code: "invalid_input", exitCode: ExitCode.USAGE, hint, details });
}
