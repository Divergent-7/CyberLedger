import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

import { z } from "zod";

export const DEFAULT_API_URL = "https://api.cyberledger.dev";
export const CREDENTIALS_FILE = "credentials.json";

const StoredCredentialsSchema = z.object({
  apiUrl: z.string(),
  token: z.string(),
  tokenId: z.string().nullable().optional(),
  organizationId: z.string().nullable().optional(),
  savedAt: z.string().optional(),
});
export type StoredCredentials = z.infer<typeof StoredCredentialsSchema>;

export function defaultConfigDir(env: Record<string, string | undefined>): string {
  const base = env.XDG_CONFIG_HOME?.trim() || join(homedir(), ".config");
  return join(base, "cyberledger-cli");
}

export function normalizeApiUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

export async function readCredentials(configDir: string): Promise<StoredCredentials | null> {
  let raw: string;
  try {
    raw = await readFile(join(configDir, CREDENTIALS_FILE), "utf8");
  } catch {
    return null;
  }
  try {
    const parsed = StoredCredentialsSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/** Writes credentials readable only by the current user (dir 0700, file 0600). */
export async function writeCredentials(
  configDir: string,
  credentials: StoredCredentials,
): Promise<string> {
  await mkdir(configDir, { recursive: true, mode: 0o700 });
  const path = join(configDir, CREDENTIALS_FILE);
  await writeFile(path, `${JSON.stringify(credentials, null, 2)}\n`, { mode: 0o600 });
  // writeFile's mode only applies on create; tighten a pre-existing file too.
  await chmod(path, 0o600);
  return path;
}

export async function deleteCredentials(configDir: string): Promise<void> {
  await rm(join(configDir, CREDENTIALS_FILE), { force: true });
}
