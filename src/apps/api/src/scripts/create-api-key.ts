import path from "node:path";
import { pathToFileURL } from "node:url";

import { Command } from "commander";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { z } from "zod";

import { generateApiKey } from "../auth/api-key.crypto.js";
import { ApiKeyNameSchema, UuidSchema } from "../common/validation.js";
import { loadMonorepoEnv } from "../database/env.js";
import * as schema from "../database/schema.js";

export interface CreateApiKeyCliOptions {
  readonly organizationId: string;
  readonly name: string;
  readonly json: boolean;
}

const CliOptionsSchema = z.object({
  organizationId: UuidSchema,
  name: ApiKeyNameSchema,
  json: z.boolean(),
});

export function parseCreateApiKeyArgs(argv: readonly string[]): CreateApiKeyCliOptions {
  const program = new Command();
  program
    .name("keys:create")
    .description("Provision a CyberLedger organization API key")
    .requiredOption("--org <uuid>", "Organization UUID")
    .requiredOption("--name <string>", "API key display name")
    .option("--json", "Output JSON payload", false)
    .allowUnknownOption(false)
    .allowExcessArguments(false)
    .exitOverride()
    .configureOutput({
      writeOut: () => {},
      writeErr: () => {},
    });

  program.parse([...argv], { from: "user" });
  const values = program.opts<{ org: string; name: string; json: boolean }>();

  const parsed = CliOptionsSchema.safeParse({
    organizationId: values.org,
    name: values.name,
    json: values.json,
  });

  if (!parsed.success) {
    const messages = parsed.error.issues.map((issue) => issue.message).join("; ");
    throw new Error(messages);
  }

  return parsed.data;
}

async function runCli(argv: readonly string[]): Promise<void> {
  const options = parseCreateApiKeyArgs(argv);
  loadMonorepoEnv("DATABASE_URL");

  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error(
      "DATABASE_URL is not set. Run `neon deploy` or `neon env pull` in the repository root.",
    );
  }

  const pool = new Pool({
    connectionString,
    max: 2,
    connectionTimeoutMillis: 10_000,
  });

  try {
    const db = drizzle(pool, { schema });
    const orgCheck = await db.execute(
      sql`SELECT 1 FROM neon_auth.organization WHERE id = ${options.organizationId} LIMIT 1`,
    );
    if (orgCheck.rows.length === 0) {
      throw new Error(`Organization ${options.organizationId} does not exist`);
    }

    const generated = generateApiKey();
    const [inserted] = await db
      .insert(schema.apiKeys)
      .values({
        organizationId: options.organizationId,
        name: options.name,
        keyPrefix: generated.keyPrefix,
        keyHash: generated.keyHash,
        createdBy: null,
      })
      .returning({
        id: schema.apiKeys.id,
        organizationId: schema.apiKeys.organizationId,
        name: schema.apiKeys.name,
        keyPrefix: schema.apiKeys.keyPrefix,
        createdAt: schema.apiKeys.createdAt,
      });

    if (!inserted) {
      throw new Error("Failed to insert API key");
    }

    const output = {
      id: inserted.id,
      organizationId: inserted.organizationId,
      name: inserted.name,
      keyPrefix: inserted.keyPrefix,
      apiKey: generated.rawKey,
      createdAt: inserted.createdAt.toISOString(),
    };

    if (options.json) {
      process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    } else {
      process.stdout.write(
        [
          "Created CyberLedger API key:",
          `  ID:              ${output.id}`,
          `  Organization ID: ${output.organizationId}`,
          `  Name:            ${output.name}`,
          `  Prefix:          ${output.keyPrefix}`,
          `  API Key:         ${output.apiKey}`,
          `  Created At:      ${output.createdAt}`,
          "",
          "Store this API key securely now. It will not be shown again.",
          "",
        ].join("\n"),
      );
    }
  } finally {
    await pool.end();
  }
}

function isDirectExecution(): boolean {
  const entrypoint = process.argv[1];
  if (!entrypoint) {
    return false;
  }
  return import.meta.url === pathToFileURL(path.resolve(entrypoint)).href;
}

if (isDirectExecution()) {
  void runCli(process.argv.slice(2)).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Error: ${message}`);
    console.error("Usage: bun run keys:create -- --org <uuid> --name <string> [--json]");
    process.exitCode = 1;
  });
}
