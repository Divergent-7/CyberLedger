import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export interface InvariantViolation {
  readonly rule: string;
  readonly file: string;
  readonly line: number;
  readonly message: string;
}

interface InvariantRule {
  readonly id: string;
  readonly appliesTo: (relativePath: string) => boolean;
  readonly pattern: RegExp;
  readonly message: string;
}

const EXCEPTION_PATTERN =
  /invariant-ignore\s+([a-z0-9-]+):\s+.+\(expires\s+(\d{4}-\d{2}-\d{2}),\s*approved:\s*[^)]+\)/;

const RULES: readonly InvariantRule[] = [
  {
    id: "no-concrete-inject",
    appliesTo: (file) =>
      file.startsWith("src/apps/api/src/") && file.endsWith(".ts") && !file.endsWith(".test.ts"),
    pattern: /@Inject\(\s*[A-Z][A-Za-z0-9_]*\s*\)/,
    message:
      "Inject the concrete class directly instead of using a single-implementation interface with @Inject(...).",
  },
  {
    id: "no-duplicate-uuid-schema",
    appliesTo: (file) =>
      file.startsWith("src/apps/api/src/") &&
      file.endsWith(".ts") &&
      !file.endsWith(".test.ts") &&
      file !== "src/apps/api/src/common/validation.ts",
    pattern: /\bz\.(?:string\(\)\.uuid|uuid)\(/,
    message:
      "Import UuidSchema from src/apps/api/src/common/validation.ts instead of defining another UUID schema.",
  },
  {
    id: "no-manual-redis-tls-servername",
    appliesTo: (file) =>
      file.startsWith("src/") && file.endsWith(".ts") && !file.endsWith(".test.ts"),
    pattern: /tls\s*[:=]\s*\{\s*servername:/,
    message:
      "Pass REDIS_URL directly to new Redis(url, opts) in RedisService instead of hand-parsing TLS servername.",
  },
  {
    id: "no-sleep-in-tests",
    appliesTo: (file) => file.startsWith("src/") && file.endsWith(".test.ts"),
    pattern: /\bBun\.sleep\s*\(/,
    message:
      "Synchronize on the real promise or flush microtasks instead of calling Bun.sleep() in unit tests.",
  },
  {
    id: "no-google-fonts-in-www",
    appliesTo: (file) =>
      file.startsWith("src/apps/www/src/") && (file.endsWith(".ts") || file.endsWith(".tsx")),
    pattern: /from\s+["']next\/font\/google["']/,
    message: 'Import fonts from the local "geist" package instead of "next/font/google".',
  },
];

function hasValidException(lineText: string, ruleId: string, todayIso: string): boolean {
  const match = EXCEPTION_PATTERN.exec(lineText);
  if (!match || match[1] !== ruleId) {
    return false;
  }
  const expires = match[2];
  return expires !== undefined && expires >= todayIso;
}

export function checkSourceContent(
  relativePath: string,
  content: string,
  todayIso = new Date().toISOString().slice(0, 10),
): InvariantViolation[] {
  const normalized = relativePath.replace(/\\/g, "/");
  const applicable = RULES.filter((rule) => rule.appliesTo(normalized));
  if (applicable.length === 0) {
    return [];
  }

  const violations: InvariantViolation[] = [];
  const lines = content.split("\n");

  for (let index = 0; index < lines.length; index += 1) {
    const lineText = lines[index] ?? "";
    for (const rule of applicable) {
      if (rule.pattern.test(lineText) && !hasValidException(lineText, rule.id, todayIso)) {
        violations.push({
          rule: rule.id,
          file: normalized,
          line: index + 1,
          message: rule.message,
        });
      }
    }
  }

  return violations;
}

function collectFiles(rootDir: string, currentDir: string, out: string[]): void {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (
      entry.name === "node_modules" ||
      entry.name === "dist" ||
      entry.name === ".next" ||
      entry.name === ".git"
    ) {
      continue;
    }

    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, out);
    } else if (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) {
      out.push(path.relative(rootDir, fullPath));
    }
  }
}

export function checkRepoInvariants(rootDir: string): InvariantViolation[] {
  const srcDir = path.join(rootDir, "src");
  if (!fs.existsSync(srcDir)) {
    return [];
  }

  const files: string[] = [];
  collectFiles(rootDir, srcDir, files);

  const violations: InvariantViolation[] = [];
  for (const relativePath of files) {
    const content = fs.readFileSync(path.join(rootDir, relativePath), "utf8");
    violations.push(...checkSourceContent(relativePath, content));
  }
  return violations;
}

function isDirectExecution(): boolean {
  const entrypoint = process.argv[1];
  if (!entrypoint) {
    return false;
  }
  return import.meta.url === pathToFileURL(path.resolve(entrypoint)).href;
}

if (isDirectExecution()) {
  const violations = checkRepoInvariants(process.cwd());
  if (violations.length > 0) {
    for (const v of violations) {
      console.error(`${v.file}:${v.line} [${v.rule}] ${v.message}`);
    }
    process.exitCode = 1;
  } else {
    process.stdout.write("All repo invariants passed.\n");
  }
}
