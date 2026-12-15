import type { NoiseFilterRules } from "../../database/schema.js";
import type { NormalizedEventFields } from "./parsers.js";

export const DEFAULT_NOISE_FILTER_RULES: Readonly<Required<NoiseFilterRules>> = {
  ignorePaths: ["/health", "/healthz", "/readyz", "/favicon.ico"],
  ignoreExtensions: [
    ".css",
    ".js",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
  ],
  dropLevels: ["trace", "debug"],
};

export interface NoiseFilterConfig {
  readonly enabled: boolean;
  readonly rules: NoiseFilterRules;
}

function extractPathname(endpoint: string): string {
  const queryIdx = endpoint.indexOf("?");
  const hashIdx = endpoint.indexOf("#");
  let end = endpoint.length;
  if (queryIdx !== -1 && queryIdx < end) end = queryIdx;
  if (hashIdx !== -1 && hashIdx < end) end = hashIdx;
  return endpoint.slice(0, end).trim().toLowerCase();
}

function matchesIgnoredPath(pathname: string, patterns: readonly string[]): boolean {
  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) {
      continue;
    }
    if (pattern.endsWith("*")) {
      const prefix = pattern.slice(0, -1);
      if (pathname.startsWith(prefix)) {
        return true;
      }
    } else if (pathname === pattern) {
      return true;
    }
  }
  return false;
}

function matchesIgnoredExtension(pathname: string, extensions: readonly string[]): boolean {
  for (const rawExt of extensions) {
    const trimmed = rawExt.trim().toLowerCase();
    if (!trimmed) {
      continue;
    }
    const ext = trimmed.startsWith(".") ? trimmed : `.${trimmed}`;
    if (pathname.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

export function shouldDropNormalizedLog(
  event: NormalizedEventFields,
  config: NoiseFilterConfig,
): boolean {
  if (!config.enabled) {
    return false;
  }

  // Never silently drop perimeter firewall or OS authentication telemetry.
  if (event.sourceLayer === "firewall" || event.sourceLayer === "linux_auth") {
    return false;
  }

  // Never drop HTTP 4xx/5xx responses — errors and probing must remain visible.
  if (event.statusCode !== null && event.statusCode !== undefined && event.statusCode >= 400) {
    return false;
  }

  const dropLevels = config.rules.dropLevels ?? DEFAULT_NOISE_FILTER_RULES.dropLevels;
  if (event.severityInitial) {
    const level = event.severityInitial.toLowerCase();
    if (dropLevels.some((candidate) => candidate.trim().toLowerCase() === level)) {
      return true;
    }
  }

  if (event.endpoint) {
    const pathname = extractPathname(event.endpoint);
    const ignorePaths = config.rules.ignorePaths ?? DEFAULT_NOISE_FILTER_RULES.ignorePaths;
    if (matchesIgnoredPath(pathname, ignorePaths)) {
      return true;
    }

    const ignoreExtensions =
      config.rules.ignoreExtensions ?? DEFAULT_NOISE_FILTER_RULES.ignoreExtensions;
    if (matchesIgnoredExtension(pathname, ignoreExtensions)) {
      return true;
    }
  }

  return false;
}
