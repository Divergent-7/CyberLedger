import { isValidIp } from "@cyberledger/contracts";
import ipaddr from "ipaddr.js";

import type { CustomFieldMappings } from "../../database/schema.js";

export type MappableField = keyof CustomFieldMappings;

export const DEFAULT_FIELD_MAPPINGS: Readonly<Record<MappableField, readonly string[]>> = {
  src_ip: [
    "src_ip",
    "srcIp",
    "client_ip",
    "clientIp",
    "remote_addr",
    "remoteAddr",
    "ip",
    "ipAddress",
    "req.headers.x-forwarded-for",
    "req.ip",
    "req.remoteAddress",
  ],
  src_port: ["src_port", "srcPort", "remote_port", "remotePort", "req.remotePort"],
  dst_ip: ["dst_ip", "dstIp", "server_ip", "serverIp", "dest_ip"],
  dst_port: ["dst_port", "dstPort", "server_port", "serverPort", "port"],
  username: [
    "username",
    "user",
    "user_name",
    "userName",
    "user_id",
    "userId",
    "actor",
    "email",
    "user.email",
    "user.name",
    "remote_user",
  ],
  http_method: ["http_method", "httpMethod", "method", "request_method", "req.method"],
  endpoint: ["endpoint", "path", "request_uri", "uri", "route", "url", "req.url"],
  status_code: ["status_code", "statusCode", "status", "httpStatus", "res.statusCode"],
  action: ["action", "event", "event_type", "eventType", "operation"],
  outcome: ["outcome", "result", "status_text"],
  severity_initial: ["severity_initial", "severity", "level", "log_level"],
  service_name: ["service_name", "serviceName", "service", "app", "name"],
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function getNestedValue(record: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(record, path)) {
    return record[path];
  }

  const segments = path.split(".");
  let current: unknown = record;
  for (const segment of segments) {
    if (!isRecord(current) || !Object.hasOwn(current, segment)) {
      return undefined;
    }
    current = current[segment];
  }
  return current;
}

export function resolveMappedValue(
  record: Record<string, unknown> | null,
  field: MappableField,
  customMappings?: CustomFieldMappings,
): unknown {
  if (!record) {
    return undefined;
  }

  const customCandidates = customMappings?.[field] ?? [];
  const defaultCandidates = DEFAULT_FIELD_MAPPINGS[field];

  for (const path of [...customCandidates, ...defaultCandidates]) {
    const value = getNestedValue(record, path);
    if (value !== undefined && value !== null && value !== "") {
      return value;
    }
  }

  return undefined;
}

export function parseNonDashString(value: unknown): string | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed === "-") {
    return null;
  }
  return trimmed;
}

export function normalizeIp(value: unknown): string | null {
  const raw = parseNonDashString(value);
  if (!raw) {
    return null;
  }

  // Handle X-Forwarded-For chains ("203.0.113.45, 10.0.0.1") by picking the first valid IP.
  const candidates = raw.split(",");
  for (const candidate of candidates) {
    let cleaned = candidate.trim();
    if (!cleaned || cleaned === "-") {
      continue;
    }

    // Strip bracketed IPv6 with optional port: "[2001:db8::1]:443" -> "2001:db8::1"
    if (cleaned.startsWith("[")) {
      const closingIdx = cleaned.indexOf("]");
      if (closingIdx > 1) {
        cleaned = cleaned.slice(1, closingIdx);
      }
    } else if (cleaned.includes(":") && cleaned.indexOf(":") === cleaned.lastIndexOf(":")) {
      // Single colon indicates IPv4:port ("203.0.113.45:54321")
      cleaned = cleaned.slice(0, cleaned.indexOf(":"));
    }

    if (isValidIp(cleaned)) {
      const parsed = ipaddr.parse(cleaned);
      if (parsed.kind() === "ipv6" && (parsed as ipaddr.IPv6).isIPv4MappedAddress()) {
        return (parsed as ipaddr.IPv6).toIPv4Address().toString();
      }
      return parsed.toString();
    }
  }

  return null;
}

export function parseBoundedInt(value: unknown, min: number, max: number): number | null {
  let num: number;
  if (typeof value === "number") {
    num = value;
  } else if (typeof value === "string") {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    num = Number.parseInt(trimmed, 10);
  } else {
    return null;
  }

  if (!Number.isInteger(num) || num < min || num > max) {
    return null;
  }
  return num;
}

export function parsePort(value: unknown): number | null {
  return parseBoundedInt(value, 0, 65_535);
}

export function parseStatusCode(value: unknown): number | null {
  return parseBoundedInt(value, 100, 599);
}

export function normalizeSeverity(value: unknown): string | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    if (value <= 10) return "trace";
    if (value <= 20) return "debug";
    if (value <= 30) return "info";
    if (value <= 40) return "medium";
    if (value <= 50) return "high";
    return "critical";
  }

  const raw = parseNonDashString(value);
  if (!raw) {
    return null;
  }

  if (/^\d+$/.test(raw)) {
    return normalizeSeverity(Number.parseInt(raw, 10));
  }

  switch (raw.toLowerCase()) {
    case "trace":
      return "trace";
    case "debug":
      return "debug";
    case "info":
    case "informational":
    case "notice":
      return "info";
    case "low":
      return "low";
    case "warn":
    case "warning":
    case "medium":
      return "medium";
    case "err":
    case "error":
    case "high":
      return "high";
    case "crit":
    case "critical":
    case "fatal":
    case "alert":
    case "emerg":
    case "emergency":
      return "critical";
    default:
      return raw.toLowerCase();
  }
}

export function severityFromHttpStatus(statusCode: number | null): string {
  if (statusCode === null) {
    return "info";
  }
  if (statusCode >= 500) {
    return "high";
  }
  if (statusCode === 401 || statusCode === 403 || statusCode === 429) {
    return "medium";
  }
  if (statusCode >= 400) {
    return "low";
  }
  return "info";
}

export function outcomeFromHttpStatus(statusCode: number | null): string | null {
  if (statusCode === null) {
    return null;
  }
  return statusCode < 400 ? "success" : "failure";
}

export function parseTimestamp(value: unknown, fallback: Date): Date {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? fallback : value;
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    const ms = value < 1_000_000_000_000 ? value * 1_000 : value;
    const parsed = new Date(ms);
    return Number.isNaN(parsed.getTime()) ? fallback : parsed;
  }

  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      return fallback;
    }
    if (/^\d+(\.\d+)?$/.test(trimmed)) {
      return parseTimestamp(Number(trimmed), fallback);
    }
    const parsed = new Date(trimmed);
    return Number.isNaN(parsed.getTime()) ? fallback : parsed;
  }

  return fallback;
}
