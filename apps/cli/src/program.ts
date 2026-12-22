import { Command, CommanderError } from "commander";

import { registerAuthCommands } from "./commands/auth.js";
import { registerLabCommands } from "./commands/lab-export.js";
import { registerOrganizationCommands } from "./commands/organization.js";
import { registerSecurityCommands } from "./commands/security.js";
import { DEFAULT_API_URL } from "./config.js";
import { CLI_VERSION, type CliDeps, examples } from "./context.js";
import { CliError, ExitCode, type ExitCodeValue } from "./errors.js";

const ROOT_HELP = `${examples([
  "cyberledger-cli login",
  "cyberledger-cli incidents list --status open --json",
  "cyberledger-cli mitigations block 203.0.113.7 --duration 60 --yes",
  "CYBERLEDGER_TOKEN=clp_... cyberledger-cli logs list --src-ip 203.0.113.7 --json",
])}
Authentication (first match wins):
  --token <token>, CYBERLEDGER_TOKEN, then credentials saved by \`login\`
  (~/.config/cyberledger-cli/credentials.json, only used for the API URL it was issued by).

Exit codes:
  0 ok · 1 error · 2 usage/validation/missing --yes · 3 auth · 4 not found · 5 conflict · 6 unavailable

With --json, results go to stdout as JSON and errors go to stderr as {"error":{code,message,hint}}.
`;

export function createProgram(deps: CliDeps): Command {
  const program = new Command()
    .name("cyberledger-cli")
    .description(
      "Manage CyberLedger from the terminal: incidents, logs, mitigations, settings, keys.",
    )
    .version(CLI_VERSION, "-v, --version")
    .option("--json", "print machine-readable JSON (stable shapes; errors as JSON on stderr)")
    .option("--api-url <url>", `API base URL (env CYBERLEDGER_API_URL, default ${DEFAULT_API_URL})`)
    .option("--token <token>", "personal access token (env CYBERLEDGER_TOKEN)")
    .showSuggestionAfterError(true)
    .addHelpText("after", ROOT_HELP);

  registerAuthCommands(program, deps);
  registerOrganizationCommands(program, deps);
  registerSecurityCommands(program, deps);
  registerLabCommands(program, deps);

  const configure = (command: Command): void => {
    command.exitOverride().configureOutput({
      writeOut: (text) => deps.stdout(text),
      writeErr: (text) => deps.stderr(text),
      // Usage errors are re-emitted by run() so --json gets a JSON error.
      outputError: () => undefined,
    });
    command.commands.forEach(configure);
  };
  configure(program);
  return program;
}

function emitError(deps: CliDeps, json: boolean, error: CliError): void {
  if (json) {
    deps.stderr(`${JSON.stringify({ error: error.toJSON() })}\n`);
    return;
  }
  deps.stderr(`Error: ${error.message}\n`);
  if (error.details && error.code === "invalid_input" && error.status !== undefined) {
    deps.stderr(`${JSON.stringify(error.details)}\n`);
  }
  if (error.hint) {
    deps.stderr(`Hint: ${error.hint}\n`);
  }
}

/** Runs the CLI with `argv` (user args only) and resolves to the process exit code. */
export async function run(argv: readonly string[], deps: CliDeps): Promise<ExitCodeValue> {
  const json = argv.includes("--json");
  const program = createProgram(deps);
  try {
    if (argv.length === 0) {
      program.outputHelp();
      return ExitCode.USAGE;
    }
    await program.parseAsync([...argv], { from: "user" });
    return ExitCode.OK;
  } catch (error: unknown) {
    if (error instanceof CommanderError) {
      if (
        error.code === "commander.helpDisplayed" ||
        error.code === "commander.version" ||
        error.code === "commander.help"
      ) {
        // Commander shows help with exitCode 1 when a group command gets no subcommand.
        return error.exitCode === 0 ? ExitCode.OK : ExitCode.USAGE;
      }
      if (error.code === "commander.executeSubCommandAsync") {
        return ExitCode.OK;
      }
      const message = error.message.replace(/^error:\s*/i, "");
      emitError(
        deps,
        json,
        new CliError(message, {
          code: "invalid_usage",
          exitCode: ExitCode.USAGE,
          hint: "Run with --help to see commands, flags, and examples.",
        }),
      );
      return ExitCode.USAGE;
    }
    if (error instanceof CliError) {
      emitError(deps, json, error);
      return error.exitCode;
    }
    const message = error instanceof Error ? error.message : String(error);
    emitError(
      deps,
      json,
      new CliError(message, { code: "internal_error", exitCode: ExitCode.ERROR }),
    );
    return ExitCode.ERROR;
  }
}
