import type { CustomFieldMappings, NewNormalizedLogRow } from "../../database/schema.js";
import type { QueuedIngestEvent } from "../ingest.schema.js";
import {
  normalizeIp,
  normalizeSeverity,
  outcomeFromHttpStatus,
  parseNonDashString,
  parsePort,
  parseStatusCode,
  parseTimestamp,
  resolveMappedValue,
  severityFromHttpStatus,
} from "./field-mapper.js";

export type NormalizedEventFields = Omit<
  NewNormalizedLogRow,
  "id" | "organizationId" | "hostId" | "incidentId" | "ingestedAt"
>;

const UFW_ACTION_RE = /\[UFW\s+(BLOCK|ALLOW|LIMIT|AUDIT)\]/i;
const UFW_KV_RE = /\b(SRC|DST|SPT|DPT|PROTO)=([^\s]+)/g;
const PFIREWALL_RE =
  /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(DROP|ALLOW)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/i;
const WIN_SECURITY_TEXT_RE =
  /Windows Security EventID=(\d+):\s*Failed logon for\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?/i;

// The quoted request can be anything a client sent: TLS bytes, an empty string, raw spaces.
const NGINX_COMBINED_RE =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3})\s+(?:\d+|-)/;
const NGINX_REQUEST_RE = /^([A-Z]+)\s+(\S.*?)(?:\s[A-Z]+\/[\d.]+)?$/;

const NGINX_TIME_RE = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/;

const NGINX_ERROR_RE = /^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+/;
const NGINX_ERROR_CLIENT_RE = /\bclient:\s*([^,\s]+)/;
const NGINX_ERROR_REQUEST_RE = /\brequest:\s*"([A-Z]+)\s+([^\s"]+)/;

// Optional "<timestamp> <host> " prefix: BSD (`Dec  7 14:02:11`) or RFC 3339
// (`2026-12-07T14:02:11.886953+02:00`, written by rsyslog on Ubuntu 24.04+).
const SYSLOG_TAG_RE =
  /^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+)?([a-zA-Z0-9_.-]+)(?:\[\d+\])?:\s*(.*)$/;
const SSH_FAILED_RE =
  /Failed\s+(?:password|publickey|keyboard-interactive\/\S+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i;
const SSH_ACCEPTED_RE =
  /Accepted\s+(?:password|publickey|keyboard-interactive\/\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i;
const SSH_INVALID_USER_RE = /Invalid user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?/i;
const SSH_DISCONNECT_RE =
  /(?:Disconnected from|Received disconnect from|Connection (?:closed|reset) by)\s+(?:(?:(invalid|authenticating)\s+)?user\s+(\S+)\s+)?(\S+)\s+port\s+(\d+)/i;
// sudo logs a rejection reason ("3 incorrect password attempts", "user NOT in sudoers")
// as the first segment, before the key=value fields.
const SUDO_EXEC_RE = /^\s*(\S+)\s*:\s*([^;=]+;)?.*\bUSER=([^\s;]+).*\bCOMMAND=(.+)$/;
// Also matches pam_unix's summary, `PAM 2 more authentication failures; ...`.
const PAM_AUTH_FAIL_RE = /authentication failures?;/i;
const PAM_RHOST_RE = /\brhost=([^\s]+)/;
const PAM_USER_RE = /\buser=([^\s]+)/;

const MONTHS: Readonly<Record<string, number>> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

function parseNginxCombinedTimestamp(raw: string, fallback: Date): Date {
  const match = NGINX_TIME_RE.exec(raw.trim());
  if (!match) {
    return fallback;
  }

  const day = Number.parseInt(match[1] ?? "", 10);
  const monthIdx = MONTHS[(match[2] ?? "").toLowerCase()];
  const year = Number.parseInt(match[3] ?? "", 10);
  const hour = Number.parseInt(match[4] ?? "", 10);
  const minute = Number.parseInt(match[5] ?? "", 10);
  const second = Number.parseInt(match[6] ?? "", 10);
  const tz = match[7] ?? "+0000";

  if (monthIdx === undefined) {
    return fallback;
  }

  const iso = `${String(year).padStart(4, "0")}-${String(monthIdx + 1).padStart(2, "0")}-${String(day).padStart(2, "0")}T${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}:${String(second).padStart(2, "0")}${tz.slice(0, 3)}:${tz.slice(3)}`;
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? fallback : parsed;
}

function tryParseJsonRecord(raw: string | null): Record<string, unknown> | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

function extractCommonStructuredFields(
  record: Record<string, unknown> | null,
  customMappings?: CustomFieldMappings,
) {
  const srcIp = normalizeIp(resolveMappedValue(record, "src_ip", customMappings));
  const srcPort = parsePort(resolveMappedValue(record, "src_port", customMappings));
  const dstIp = normalizeIp(resolveMappedValue(record, "dst_ip", customMappings));
  const dstPort = parsePort(resolveMappedValue(record, "dst_port", customMappings));
  const username = parseNonDashString(resolveMappedValue(record, "username", customMappings));
  const rawMethod = parseNonDashString(resolveMappedValue(record, "http_method", customMappings));
  const httpMethod = rawMethod ? rawMethod.toUpperCase() : null;
  const endpoint = parseNonDashString(resolveMappedValue(record, "endpoint", customMappings));
  const statusCode = parseStatusCode(resolveMappedValue(record, "status_code", customMappings));
  const action = parseNonDashString(resolveMappedValue(record, "action", customMappings));
  const outcome = parseNonDashString(resolveMappedValue(record, "outcome", customMappings));
  const severityInitial = normalizeSeverity(
    resolveMappedValue(record, "severity_initial", customMappings),
  );
  const serviceName = parseNonDashString(
    resolveMappedValue(record, "service_name", customMappings),
  );

  return {
    srcIp,
    srcPort,
    dstIp,
    dstPort,
    username,
    httpMethod,
    endpoint,
    statusCode,
    action,
    outcome,
    severityInitial,
    serviceName,
  };
}

function parseWindowsEventId(record: Record<string, unknown> | null): number | null {
  if (!record) {
    return null;
  }
  const raw = record.EventID ?? record.event_id ?? record.eventId;
  if (typeof raw === "number" && Number.isInteger(raw)) {
    return raw;
  }
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    return Number.parseInt(raw.trim(), 10);
  }
  return null;
}

function getWindowsStringInserts(record: Record<string, unknown> | null): string[] {
  if (!record) {
    return [];
  }
  const raw = record.StringInserts ?? record.string_inserts;
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.map((item) => (typeof item === "string" ? item : item == null ? "" : String(item)));
}

function getInsertString(inserts: readonly string[], index: number): string | null {
  if (index < 0 || index >= inserts.length) {
    return null;
  }
  return parseNonDashString(inserts[index]);
}

function parseFirewallEvent(
  event: QueuedIngestEvent,
  fallbackTimestamp: Date,
  customMappings?: CustomFieldMappings,
): NormalizedEventFields {
  const structured = extractCommonStructuredFields(event.rawData, customMappings);
  const message = event.message ?? "";

  let timestamp = parseTimestamp(event.timestamp, fallbackTimestamp);
  let srcIp = structured.srcIp;
  let dstIp = structured.dstIp;
  let srcPort = structured.srcPort;
  let dstPort = structured.dstPort;
  let action = structured.action;
  let outcome = structured.outcome;
  let severityInitial = structured.severityInitial;
  let detectedService: string | null = null;
  let rawMessage = event.message;

  const pfirewallMatch = PFIREWALL_RE.exec(message.trim());
  const winEventId = parseWindowsEventId(event.rawData);

  if (pfirewallMatch) {
    detectedService = "windows_firewall";
    if (event.timestamp === null && pfirewallMatch[1] && pfirewallMatch[2]) {
      timestamp = parseTimestamp(`${pfirewallMatch[1]}T${pfirewallMatch[2]}Z`, fallbackTimestamp);
    }
    const verb = (pfirewallMatch[3] ?? "").toUpperCase();
    srcIp = srcIp ?? normalizeIp(pfirewallMatch[5]);
    dstIp = dstIp ?? normalizeIp(pfirewallMatch[6]);
    srcPort = srcPort ?? parsePort(parseNonDashString(pfirewallMatch[7]));
    dstPort = dstPort ?? parsePort(parseNonDashString(pfirewallMatch[8]));
    action = action ?? (verb === "DROP" ? "block" : "allow");
    outcome = outcome ?? (verb === "DROP" ? "denied" : "allowed");
    severityInitial = severityInitial ?? (verb === "DROP" ? "medium" : "info");
  } else if (winEventId === 5152 || winEventId === 5157) {
    detectedService = "windows_wfp";
    const inserts = getWindowsStringInserts(event.rawData);
    srcIp = srcIp ?? normalizeIp(event.rawData?.SourceAddress ?? getInsertString(inserts, 3));
    srcPort = srcPort ?? parsePort(event.rawData?.SourcePort ?? getInsertString(inserts, 4));
    dstIp = dstIp ?? normalizeIp(event.rawData?.DestAddress ?? getInsertString(inserts, 5));
    dstPort = dstPort ?? parsePort(event.rawData?.DestPort ?? getInsertString(inserts, 6));
    action = action ?? "block";
    outcome = outcome ?? "denied";
    severityInitial = severityInitial ?? "medium";
    if (!rawMessage) {
      rawMessage = `Windows WFP EventID=${winEventId}: Blocked traffic from ${srcIp ?? "unknown"} to ${dstIp ?? "unknown"}${dstPort ? `:${dstPort}` : ""}`;
    }
  } else {
    for (const match of message.matchAll(UFW_KV_RE)) {
      const key = match[1];
      const value = match[2];
      if (key === "SRC" && !srcIp) srcIp = normalizeIp(value);
      else if (key === "DST" && !dstIp) dstIp = normalizeIp(value);
      else if (key === "SPT" && srcPort === null) srcPort = parsePort(value);
      else if (key === "DPT" && dstPort === null) dstPort = parsePort(value);
    }

    const ufwMatch = UFW_ACTION_RE.exec(message);
    const ufwVerb = ufwMatch?.[1]?.toLowerCase() ?? null;

    action = action ?? ufwVerb ?? "packet_event";
    outcome =
      outcome ??
      (ufwVerb === "block" || ufwVerb === "limit"
        ? "denied"
        : ufwVerb === "allow"
          ? "allowed"
          : "unknown");
    severityInitial =
      severityInitial ??
      (ufwVerb === "block" || ufwVerb === "limit"
        ? "medium"
        : ufwVerb === "audit"
          ? "low"
          : "info");
  }

  return {
    timestamp,
    sourceLayer: "firewall",
    serviceName: event.serviceName ?? structured.serviceName ?? detectedService ?? "ufw",
    srcIp,
    srcPort,
    dstIp,
    dstPort,
    username: structured.username,
    httpMethod: null,
    endpoint: null,
    statusCode: null,
    action: action ?? "packet_event",
    outcome: outcome ?? "unknown",
    severityInitial: severityInitial ?? "info",
    rawMessage,
    rawData: event.rawData,
  };
}

function parseNginxEvent(
  event: QueuedIngestEvent,
  fallbackTimestamp: Date,
  customMappings?: CustomFieldMappings,
): NormalizedEventFields {
  const parsedMessageJson = tryParseJsonRecord(event.message);
  const mergedRecord =
    parsedMessageJson && event.rawData
      ? { ...event.rawData, ...parsedMessageJson }
      : (parsedMessageJson ?? event.rawData);

  const structured = extractCommonStructuredFields(mergedRecord, customMappings);
  const message = event.message ?? "";

  let timestamp = parseTimestamp(
    event.timestamp ?? mergedRecord?.time_iso8601 ?? mergedRecord?.timestamp ?? mergedRecord?.time,
    fallbackTimestamp,
  );
  let srcIp = structured.srcIp;
  let username = structured.username;
  let httpMethod = structured.httpMethod;
  let endpoint = structured.endpoint;
  let statusCode = structured.statusCode;
  let action = structured.action;
  let severityInitial = structured.severityInitial;

  const combinedMatch = NGINX_COMBINED_RE.exec(message);
  if (combinedMatch) {
    srcIp = srcIp ?? normalizeIp(combinedMatch[1]);
    username = username ?? parseNonDashString(combinedMatch[2]);
    if (event.timestamp === null && combinedMatch[3]) {
      timestamp = parseNginxCombinedTimestamp(combinedMatch[3], fallbackTimestamp);
    }
    const requestMatch = NGINX_REQUEST_RE.exec(combinedMatch[4] ?? "");
    httpMethod = httpMethod ?? requestMatch?.[1] ?? null;
    endpoint = endpoint ?? parseNonDashString(requestMatch?.[2]);
    statusCode = statusCode ?? parseStatusCode(combinedMatch[5]);
    action = action ?? "http_request";
  } else {
    const errorMatch = NGINX_ERROR_RE.exec(message);
    if (errorMatch) {
      if (event.timestamp === null && errorMatch[1]) {
        const normalizedIso = `${errorMatch[1].replace(/\//g, "-").replace(" ", "T")}Z`;
        timestamp = parseTimestamp(normalizedIso, fallbackTimestamp);
      }
      severityInitial = severityInitial ?? normalizeSeverity(errorMatch[2]);
      const clientMatch = NGINX_ERROR_CLIENT_RE.exec(message);
      srcIp = srcIp ?? normalizeIp(clientMatch?.[1]);
      const requestMatch = NGINX_ERROR_REQUEST_RE.exec(message);
      httpMethod = httpMethod ?? requestMatch?.[1]?.toUpperCase() ?? null;
      endpoint = endpoint ?? parseNonDashString(requestMatch?.[2]);
      action = action ?? "nginx_error";
    }
  }

  const finalAction = action ?? "http_request";
  const outcome =
    structured.outcome ??
    outcomeFromHttpStatus(statusCode) ??
    (finalAction === "nginx_error" ? "failure" : "unknown");
  const finalSeverity = severityInitial ?? severityFromHttpStatus(statusCode);

  return {
    timestamp,
    sourceLayer: "nginx",
    serviceName: event.serviceName ?? structured.serviceName ?? "nginx",
    srcIp,
    srcPort: structured.srcPort,
    dstIp: structured.dstIp,
    dstPort: structured.dstPort,
    username,
    httpMethod,
    endpoint,
    statusCode,
    action: finalAction,
    outcome,
    severityInitial: finalSeverity,
    rawMessage: event.message,
    rawData: mergedRecord,
  };
}

function parseLinuxAuthEvent(
  event: QueuedIngestEvent,
  fallbackTimestamp: Date,
  customMappings?: CustomFieldMappings,
): NormalizedEventFields {
  const structured = extractCommonStructuredFields(event.rawData, customMappings);
  const message = event.message ?? "";

  let srcIp = structured.srcIp;
  let srcPort = structured.srcPort;
  let dstPort = structured.dstPort;
  let username = structured.username;
  let action = structured.action;
  let outcome = structured.outcome;
  let severityInitial = structured.severityInitial;
  let rawMessage = event.message;

  const winEventId = parseWindowsEventId(event.rawData);
  const winTextMatch = winEventId === null ? WIN_SECURITY_TEXT_RE.exec(message) : null;
  const effectiveWinEventId =
    winEventId ?? (winTextMatch?.[1] ? Number.parseInt(winTextMatch[1], 10) : null);

  if (effectiveWinEventId !== null) {
    const inserts = getWindowsStringInserts(event.rawData);
    const namedUser = parseNonDashString(
      event.rawData?.TargetUserName ?? event.rawData?.SubjectUserName,
    );
    const namedIp = normalizeIp(event.rawData?.IpAddress);
    const namedPort = parsePort(event.rawData?.IpPort);
    const namedLogonType = parseNonDashString(event.rawData?.LogonType);

    if (effectiveWinEventId === 4625) {
      username =
        username ??
        namedUser ??
        getInsertString(inserts, 5) ??
        parseNonDashString(winTextMatch?.[2]);
      srcIp = srcIp ?? namedIp ?? normalizeIp(getInsertString(inserts, 19) ?? winTextMatch?.[3]);
      srcPort =
        srcPort ?? namedPort ?? parsePort(getInsertString(inserts, 20) ?? winTextMatch?.[4]);
      const logonType = namedLogonType ?? getInsertString(inserts, 10);
      if (dstPort === null) {
        if (logonType === "10") dstPort = 3389;
        else if (logonType === "3") dstPort = 445;
      }
      action = action ?? "win_logon";
      outcome = outcome ?? "failure";
      const isPrivilegedTarget =
        username !== null && ["administrator", "admin", "root"].includes(username.toLowerCase());
      severityInitial =
        severityInitial ?? (isPrivilegedTarget || logonType === "10" ? "high" : "medium");
      if (!rawMessage) {
        rawMessage = `Windows Security 4625: Failed logon for ${username ?? "unknown"} from ${srcIp ?? "local"}${logonType ? ` (LogonType=${logonType})` : ""}`;
      }
    } else if (effectiveWinEventId === 4624) {
      username = username ?? namedUser ?? getInsertString(inserts, 5);
      const logonType = namedLogonType ?? getInsertString(inserts, 8);
      srcIp = srcIp ?? namedIp ?? normalizeIp(getInsertString(inserts, 18));
      srcPort = srcPort ?? namedPort ?? parsePort(getInsertString(inserts, 19));
      if (dstPort === null) {
        if (logonType === "10") dstPort = 3389;
        else if (logonType === "3") dstPort = 445;
      }
      action = action ?? "win_logon";
      outcome = outcome ?? "success";
      severityInitial = severityInitial ?? "info";
      if (!rawMessage) {
        rawMessage = `Windows Security 4624: Successful logon for ${username ?? "unknown"} from ${srcIp ?? "local"}${logonType ? ` (LogonType=${logonType})` : ""}`;
      }
    } else if (effectiveWinEventId === 4740) {
      username = username ?? namedUser ?? getInsertString(inserts, 0);
      action = action ?? "win_account_lockout";
      outcome = outcome ?? "failure";
      severityInitial = severityInitial ?? "high";
      if (!rawMessage) {
        rawMessage = `Windows Security 4740: Account locked out for ${username ?? "unknown"}`;
      }
    } else if (effectiveWinEventId === 4672) {
      username = username ?? namedUser ?? getInsertString(inserts, 1);
      action = action ?? "win_priv_logon";
      outcome = outcome ?? "success";
      severityInitial = severityInitial ?? "low";
      if (!rawMessage) {
        rawMessage = `Windows Security 4672: Special privileges assigned to ${username ?? "unknown"}`;
      }
    } else if (effectiveWinEventId === 4720) {
      username = username ?? namedUser ?? getInsertString(inserts, 0);
      action = action ?? "win_user_created";
      outcome = outcome ?? "success";
      severityInitial = severityInitial ?? "medium";
      if (!rawMessage) {
        rawMessage = `Windows Security 4720: User account created (${username ?? "unknown"})`;
      }
    } else {
      username = username ?? namedUser;
      srcIp = srcIp ?? namedIp;
      srcPort = srcPort ?? namedPort;
      action = action ?? `win_event_${effectiveWinEventId}`;
      outcome = outcome ?? "unknown";
      severityInitial = severityInitial ?? "info";
    }

    return {
      timestamp: parseTimestamp(event.timestamp, fallbackTimestamp),
      sourceLayer: "linux_auth",
      serviceName: event.serviceName ?? structured.serviceName ?? "windows_security",
      srcIp,
      srcPort,
      dstIp: structured.dstIp,
      dstPort,
      username,
      httpMethod: null,
      endpoint: null,
      statusCode: null,
      action,
      outcome,
      severityInitial,
      rawMessage,
      rawData: event.rawData,
    };
  }

  const tagMatch = SYSLOG_TAG_RE.exec(message);
  const syslogService = tagMatch?.[1] ?? null;
  const body = tagMatch?.[2] ?? message;

  const failedMatch = SSH_FAILED_RE.exec(body);
  const acceptedMatch = !failedMatch ? SSH_ACCEPTED_RE.exec(body) : null;
  const invalidUserMatch = !failedMatch && !acceptedMatch ? SSH_INVALID_USER_RE.exec(body) : null;
  const disconnectMatch =
    !failedMatch && !acceptedMatch && !invalidUserMatch ? SSH_DISCONNECT_RE.exec(body) : null;
  const sudoMatch =
    syslogService === "sudo" || (!failedMatch && !acceptedMatch && SUDO_EXEC_RE.test(body))
      ? SUDO_EXEC_RE.exec(body)
      : null;

  if (failedMatch) {
    const isInvalidUser = Boolean(failedMatch[1]);
    username = username ?? parseNonDashString(failedMatch[2]);
    srcIp = srcIp ?? normalizeIp(failedMatch[3]);
    srcPort = srcPort ?? parsePort(failedMatch[4]);
    dstPort = dstPort ?? 22;
    action = action ?? "ssh_login";
    outcome = outcome ?? "failure";
    severityInitial = severityInitial ?? (isInvalidUser || username === "root" ? "high" : "medium");
  } else if (acceptedMatch) {
    username = username ?? parseNonDashString(acceptedMatch[1]);
    srcIp = srcIp ?? normalizeIp(acceptedMatch[2]);
    srcPort = srcPort ?? parsePort(acceptedMatch[3]);
    dstPort = dstPort ?? 22;
    action = action ?? "ssh_login";
    outcome = outcome ?? "success";
    severityInitial = severityInitial ?? "info";
  } else if (invalidUserMatch) {
    username = username ?? parseNonDashString(invalidUserMatch[1]);
    srcIp = srcIp ?? normalizeIp(invalidUserMatch[2]);
    srcPort = srcPort ?? parsePort(invalidUserMatch[3]);
    dstPort = dstPort ?? 22;
    action = action ?? "ssh_invalid_user";
    outcome = outcome ?? "failure";
    severityInitial = severityInitial ?? "high";
  } else if (disconnectMatch) {
    username = username ?? parseNonDashString(disconnectMatch[2]);
    srcIp = srcIp ?? normalizeIp(disconnectMatch[3]);
    srcPort = srcPort ?? parsePort(disconnectMatch[4]);
    dstPort = dstPort ?? 22;
    // `Disconnected from user X` is written when any authenticated session ends
    // normally, so only preauth closes are failures.
    const isPreauth = Boolean(disconnectMatch[1]) || body.includes("[preauth]");
    action = action ?? "ssh_disconnect";
    outcome = outcome ?? (isPreauth ? "failure" : "unknown");
    severityInitial = severityInitial ?? (isPreauth ? "low" : "info");
  } else if (sudoMatch) {
    username = username ?? parseNonDashString(sudoMatch[1]);
    const rejected = sudoMatch[2] !== undefined;
    const targetUser = parseNonDashString(sudoMatch[3]);
    action = action ?? "sudo_exec";
    outcome = outcome ?? (rejected ? "failure" : "success");
    severityInitial = severityInitial ?? (targetUser === "root" ? "medium" : "info");
  } else if (PAM_AUTH_FAIL_RE.test(body)) {
    const rhostMatch = PAM_RHOST_RE.exec(body);
    const userMatch = PAM_USER_RE.exec(body);
    srcIp = srcIp ?? normalizeIp(rhostMatch?.[1]);
    username = username ?? parseNonDashString(userMatch?.[1]);
    action = action ?? "pam_auth";
    outcome = outcome ?? "failure";
    severityInitial = severityInitial ?? "medium";
  }

  return {
    timestamp: parseTimestamp(event.timestamp, fallbackTimestamp),
    sourceLayer: "linux_auth",
    serviceName: event.serviceName ?? structured.serviceName ?? syslogService ?? "linux_auth",
    srcIp,
    srcPort,
    dstIp: structured.dstIp,
    dstPort,
    username,
    httpMethod: null,
    endpoint: null,
    statusCode: null,
    action: action ?? "auth_event",
    outcome: outcome ?? "unknown",
    severityInitial: severityInitial ?? "info",
    rawMessage: event.message,
    rawData: event.rawData,
  };
}

function parseCustomAppEvent(
  event: QueuedIngestEvent,
  fallbackTimestamp: Date,
  customMappings?: CustomFieldMappings,
): NormalizedEventFields {
  const parsedMessageJson = tryParseJsonRecord(event.message);
  const mergedRecord =
    parsedMessageJson && event.rawData
      ? { ...event.rawData, ...parsedMessageJson }
      : (parsedMessageJson ?? event.rawData);

  const structured = extractCommonStructuredFields(mergedRecord, customMappings);
  const outcome = structured.outcome ?? outcomeFromHttpStatus(structured.statusCode);
  const severityInitial =
    structured.severityInitial ?? severityFromHttpStatus(structured.statusCode);

  return {
    timestamp: parseTimestamp(
      event.timestamp ?? mergedRecord?.timestamp ?? mergedRecord?.time ?? mergedRecord?.ts,
      fallbackTimestamp,
    ),
    sourceLayer: "custom_app",
    serviceName: event.serviceName ?? structured.serviceName ?? "custom_app",
    srcIp: structured.srcIp,
    srcPort: structured.srcPort,
    dstIp: structured.dstIp,
    dstPort: structured.dstPort,
    username: structured.username,
    httpMethod: structured.httpMethod,
    endpoint: structured.endpoint,
    statusCode: structured.statusCode,
    action: structured.action ?? (structured.httpMethod ? "http_request" : "app_log"),
    outcome: outcome ?? "unknown",
    severityInitial,
    rawMessage: event.message,
    rawData: mergedRecord,
  };
}

export function normalizeEvent(
  event: QueuedIngestEvent,
  fallbackTimestamp: Date,
  customMappings?: CustomFieldMappings,
): NormalizedEventFields {
  switch (event.sourceLayer) {
    case "firewall":
      return parseFirewallEvent(event, fallbackTimestamp, customMappings);
    case "nginx":
      return parseNginxEvent(event, fallbackTimestamp, customMappings);
    case "linux_auth":
      return parseLinuxAuthEvent(event, fallbackTimestamp, customMappings);
    case "custom_app":
      return parseCustomAppEvent(event, fallbackTimestamp, customMappings);
  }
}
