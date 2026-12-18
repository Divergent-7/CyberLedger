import { execFileSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { SQL } from "bun";
import { Command } from "commander";

import { loadMonorepoEnv } from "../database/env.js";

export interface DbQueryCliOptions {
  readonly sql: string;
  readonly params: unknown[];
  readonly railwayService: string | null;
}

export function parseDbQueryArgs(argv: readonly string[]): DbQueryCliOptions {
  const program = new Command();
  program
    .name("db:query")
    .description("Run a read-only SQL query against CyberLedger Postgres and print JSON rows")
    .argument("<sql>", "SQL SELECT statement to execute inside BEGIN TRANSACTION READ ONLY")
    .option("--params <json>", "JSON array of positional query parameters ($1, $2, ...)", "[]")
    .option(
      "--railway [service]",
      "Read DATABASE_URL from a Railway service (default: cyberledger-api)",
    )
    .allowUnknownOption(false)
    .allowExcessArguments(false)
    .exitOverride()
    .configureOutput({
      writeOut: () => {},
      writeErr: () => {},
    });

  program.parse([...argv], { from: "user" });
  const [sqlText] = program.processedArgs as [string];
  const opts = program.opts<{ params: string; railway?: string | boolean }>();

  let parsedParams: unknown;
  try {
    parsedParams = JSON.parse(opts.params);
  } catch (error) {
    throw new Error(
      `Invalid --params JSON: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  if (!Array.isArray(parsedParams)) {
    throw new Error("--params must be a JSON array");
  }

  const railwayService =
    opts.railway === true
      ? "cyberledger-api"
      : typeof opts.railway === "string" && opts.railway.trim().length > 0
        ? opts.railway.trim()
        : null;

  return {
    sql: sqlText,
    params: parsedParams,
    railwayService,
  };
}

function resolveDatabaseUrl(railwayService: string | null): string {
  if (railwayService) {
    const raw = execFileSync("railway", ["variables", "--service", railwayService, "--json"], {
      encoding: "utf8",
    });
    const vars = JSON.parse(raw) as Record<string, string | undefined>;
    if (!vars.DATABASE_URL) {
      throw new Error(`Railway service "${railwayService}" does not define DATABASE_URL.`);
    }
    return vars.DATABASE_URL;
  }

  loadMonorepoEnv("DATABASE_URL");
  const url = process.env.DATABASE_URL;
  if (!url) {
    throw new Error(
      "DATABASE_URL is not set. Pass --railway [service] or run `neon env pull` in the repo root.",
    );
  }
  return url;
}

async function runCli(argv: readonly string[]): Promise<void> {
  const options = parseDbQueryArgs(argv);
  const connectionString = resolveDatabaseUrl(options.railwayService);

  const client = new SQL({
    url: connectionString,
    max: 1,
    connectionTimeout: 10,
  });

  try {
    const rows = await client.begin("READ ONLY", async (tx) => {
      // A bare `tx.unsafe(sql)` without params uses the simple protocol, which runs
      // "COMMIT; <write>" outside the read-only transaction. Nesting it in a tagged
      // query forces a prepared statement, which Postgres limits to one command.
      return await tx`${tx.unsafe(options.sql, options.params)}`;
    });
    // eslint-disable-next-line no-console -- CLI stdout output
    console.log(JSON.stringify(Array.from(rows), null, 2));
  } finally {
    await client.close();
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  runCli(process.argv.slice(2)).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
