import path from "node:path";
import { pathToFileURL } from "node:url";

import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { z } from "zod";

import { generateApiKey } from "../auth/api-key.crypto.js";
import { loadMonorepoEnv } from "../database/env.js";
import * as schema from "../database/schema.js";

export interface CreateApiKeyCliOptions {
  readonly organizationId: string;
  readonly name: string;
  readonly json: boolean;
}

const CliOptionsSchema = z.object({
  organizationId: z.string().uuid("--org must be a valid UUID"),
  name: z
    .string()
    .trim()
    .min(1, "--name must not be empty")
    .max(120, "--name must be at most 120 characters"),
  json: z.boolean(),
});

export function parseCreateApiKeyArgs(argv: readonly string[]): CreateApiKeyCliOptions {
  let org: string | undefined;
  let name: string | undefined;
  let json = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }

    if (arg === "--json") {
      json = true;
      continue;
    }

    if (arg === "--org") {
      const value = argv[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for --org");
      }
      org = value;
      i += 1;
      continue;
    }

    if (arg.startsWith("--org=")) {
      org = arg.slice("--org=".length);
      continue;
    }

    if (arg === "--name") {
      const value = argv[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for --name");
      }
      name = value;
      i += 1;
      continue;
    }

    if (arg.startsWith("--name=")) {
      name = arg.slice("--name=".length);
      continue;
    }

    throw new Error(`Unknown argument: ${arg}`);
  }

  if (org === undefined) {
    throw new Error("Missing required flag: --org <uuid>");
  }

  if (name === undefined) {
    throw new Error("Missing required flag: --name <string>");
  }

  const parsed = CliOptionsSchema.safeParse({
    organizationId: org,
    name,
    json,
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
