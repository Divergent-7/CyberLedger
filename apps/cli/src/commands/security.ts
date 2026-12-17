import {
  type ApiIncident,
  ApiIncidentDetailSchema,
  ApiIncidentSchema,
  ApiLogsResponseSchema,
  type ApiMitigationWithDeliveries,
  ApiMitigationWithDeliveriesSchema,
  BlockIpBodySchema,
  IncidentSeveritySchema,
  IncidentStatusSchema,
  ListIncidentsQuerySchema,
  ListLogsQuerySchema,
  ListMitigationsQuerySchema,
  LogOutcomeSchema,
  LOGS_MAX_PAGE_SIZE,
  LogSourceLayerSchema,
  MitigationActionSchema,
  UnblockIpBodySchema,
  UpdateIncidentStatusSchema,
  UuidSchema,
} from "@cyberledger/contracts";
import { type Command, Option } from "commander";
import { z } from "zod";

import { action, type CliDeps, examples, parseIntFlag, requireYes, validate } from "../context.js";
import type { QueryParams } from "../http.js";
import { fields, list } from "../output.js";
import { registerLogsExportCommand } from "./logs-export.js";

const ID_FLAG = { "": "<id>" };

/** Keeps only the flags the user actually passed, as raw strings for the query string. */
function pickQuery(options: Record<string, unknown>, mapping: Record<string, string>): QueryParams {
  const query: QueryParams = {};
  for (const [option, param] of Object.entries(mapping)) {
    const value = options[option];
    if (typeof value === "string") query[param] = value;
  }
  return query;
}

function pageOptions(command: Command, maxLimit: number): Command {
  return command
    .option("--limit <n>", `page size (1-${maxLimit}, default 50)`)
    .option("--offset <n>", "number of items to skip");
}

function incidentRows(incidents: readonly ApiIncident[]): string {
  return list(
    incidents,
    "No incidents.",
    ["ID", "SEVERITY", "STATUS", "RISK", "ATTACKER", "TITLE", "LAST SEEN"],
    (i) => [i.id, i.severity, i.status, i.riskScore, i.attackerIp, i.title, i.lastSeenAt],
  );
}

function renderMitigation(result: ApiMitigationWithDeliveries): string {
  const m = result.mitigation;
  const applied = result.deliveries.filter((d) => d.status === "applied").length;
  return fields([
    ["Mitigation", m.id],
    ["Action", m.action],
    ["Target", m.targetIp],
    ["Expires", m.expiresAt ?? (m.action === "block" ? "never" : null)],
    ["Incident", m.incidentId],
    ["Deliveries", `${applied}/${result.deliveries.length} applied`],
  ]);
}

const choice = (flags: string, description: string, values: readonly string[]) =>
  new Option(flags, description).choices([...values]);

export function registerSecurityCommands(program: Command, deps: CliDeps): void {
  // ---- incidents ------------------------------------------------------------------------------
  const incidents = program.command("incidents").description("Correlated attack incidents.");

  pageOptions(
    incidents
      .command("list")
      .description("List incidents.")
      .addOption(choice("--status <status>", "filter by status", IncidentStatusSchema.options))
      .addOption(
        choice("--severity <severity>", "filter by severity", IncidentSeveritySchema.options),
      )
      .option("--attacker-ip <ip>", "filter by attacker IP"),
    100,
  )
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli incidents list --status open --severity critical --json",
        "cyberledger-cli incidents list --attacker-ip 203.0.113.7",
      ]),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        const query = pickQuery(options, {
          status: "status",
          severity: "severity",
          attackerIp: "attacker_ip",
          limit: "limit",
          offset: "offset",
        });
        validate(ListIncidentsQuerySchema, query);
        const result = await ctx.api.request("GET", "/api/v1/incidents", {
          query,
          schema: z.looseObject({ incidents: z.array(ApiIncidentSchema) }),
        });
        ctx.print(result, (r) => incidentRows(r.incidents));
      }),
    );

  incidents
    .command("show")
    .description("Show an incident with its storyline, remediation, recent logs, and IP profile.")
    .argument("<id>", "incident id")
    .addHelpText("after", examples(["cyberledger-cli incidents show 0190... --json"]))
    .action(
      action(deps, async (ctx, [id]) => {
        const incidentId = validate(UuidSchema, id, ID_FLAG);
        const result = await ctx.api.request("GET", `/api/v1/incidents/${incidentId}`, {
          schema: ApiIncidentDetailSchema,
        });
        ctx.print(result, ({ incident: i, recentLogs, ipProfile }) =>
          [
            fields([
              ["Incident", i.id],
              ["Title", i.title],
              ["Severity", `${i.severity} (risk ${i.riskScore})`],
              ["Status", i.status],
              ["Attacker", i.attackerIp],
              ["Layers", i.layersTouched.join(", ")],
              ["MITRE", [...i.mitreTactics, ...i.mitreTechniques].join(", ")],
              ["Events", i.eventCount],
              ["First seen", i.firstSeenAt],
              ["Last seen", i.lastSeenAt],
              ["Profile events (60m)", ipProfile?.totalEvents],
              ["Recent logs", recentLogs.length],
            ]),
            i.aiStoryline ? `\n${i.aiStoryline}` : "",
            i.remediationSteps.length > 0
              ? `\nRemediation:\n${i.remediationSteps.map((step) => `  - ${step}`).join("\n")}`
              : "",
          ]
            .filter(Boolean)
            .join("\n"),
        );
      }),
    );

  incidents
    .command("set-status")
    .description("Set an incident's status.")
    .argument("<id>", "incident id")
    .argument("<status>", `one of: ${IncidentStatusSchema.options.join(", ")}`)
    .addHelpText(
      "after",
      examples(["cyberledger-cli incidents set-status 0190... resolved --json"]),
    )
    .action(
      action(deps, async (ctx, [id, status]) => {
        const incidentId = validate(UuidSchema, id, ID_FLAG);
        const body = validate(UpdateIncidentStatusSchema, { status }, { status: "<status>" });
        const result = await ctx.api.request("PATCH", `/api/v1/incidents/${incidentId}/status`, {
          schema: ApiIncidentSchema,
          body,
        });
        ctx.print(result, (i) => `Incident ${i.id} is now ${i.status}.`);
      }),
    );

  // ---- logs -----------------------------------------------------------------------------------
  const logs = program.command("logs").description("Normalized security logs.");

  pageOptions(
    logs
      .command("list")
      .description("List logs, newest first.")
      .addOption(choice("--source-layer <layer>", "log layer", LogSourceLayerSchema.options))
      .option("--src-ip <ip>", "filter by source IP")
      .option("--host-id <id>", "filter by host id")
      .option("--incident-id <id>", "filter by incident id")
      .addOption(choice("--outcome <outcome>", "filter by outcome", LogOutcomeSchema.options))
      .option("--search <text>", "case-insensitive text search")
      .option("--from <iso8601>", "earliest timestamp, e.g. 2026-12-01T00:00:00Z")
      .option("--to <iso8601>", "latest timestamp"),
    LOGS_MAX_PAGE_SIZE,
  )
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli logs list --source-layer linux_auth --outcome failure --limit 200 --json",
        "cyberledger-cli logs list --incident-id 0190... --json",
      ]),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        const query = pickQuery(options, {
          sourceLayer: "source_layer",
          srcIp: "src_ip",
          hostId: "host_id",
          incidentId: "incident_id",
          outcome: "outcome",
          search: "search",
          from: "from",
          to: "to",
          limit: "limit",
          offset: "offset",
        });
        validate(ListLogsQuerySchema, query);
        const result = await ctx.api.request("GET", "/api/v1/logs", {
          query,
          schema: ApiLogsResponseSchema,
        });
        ctx.print(result, (r) =>
          [
            list(r.logs, "No logs.", ["TIME", "LAYER", "SOURCE", "OUTCOME", "SUMMARY"], (l) => [
              l.timestamp,
              l.sourceLayer,
              l.srcIp,
              l.outcome,
              l.rawMessage ?? [l.httpMethod, l.endpoint, l.statusCode].filter(Boolean).join(" "),
            ]),
            `\nShowing ${r.logs.length} of ${r.total} (offset ${r.offset}).`,
          ].join("\n"),
        );
      }),
    );

  registerLogsExportCommand(logs, deps);

  // ---- mitigations ----------------------------------------------------------------------------
  const mitigations = program
    .command("mitigations")
    .description("IP blocks and unblocks pushed to your hosts.");

  pageOptions(
    mitigations
      .command("list")
      .description("List mitigations with their per-host delivery status.")
      .option("--target-ip <ip>", "filter by target IP")
      .addOption(choice("--action <action>", "block or unblock", MitigationActionSchema.options)),
    100,
  )
    .addHelpText("after", examples(["cyberledger-cli mitigations list --action block --json"]))
    .action(
      action(deps, async (ctx, _args, options) => {
        const query = pickQuery(options, {
          targetIp: "target_ip",
          action: "action",
          limit: "limit",
          offset: "offset",
        });
        validate(ListMitigationsQuerySchema, query);
        const result = await ctx.api.request("GET", "/api/v1/mitigations", {
          query,
          schema: z.looseObject({ mitigations: z.array(ApiMitigationWithDeliveriesSchema) }),
        });
        ctx.print(result, (r) =>
          list(
            r.mitigations,
            "No mitigations.",
            ["ID", "ACTION", "TARGET", "SOURCE", "EXPIRES", "APPLIED", "CREATED"],
            ({ mitigation: m, deliveries }) => [
              m.id,
              m.action,
              m.targetIp,
              m.triggerSource,
              m.expiresAt,
              `${deliveries.filter((d) => d.status === "applied").length}/${deliveries.length}`,
              m.createdAt,
            ],
          ),
        );
      }),
    );

  mitigations
    .command("block")
    .description("Block an IP on every host (requires --yes).")
    .argument("<ip>", "IPv4 or IPv6 address")
    .option("--incident <id>", "link the block to an incident")
    .option("--duration <minutes>", "auto-unblock after this many minutes (default: org setting)")
    .option("--yes", "confirm the block")
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli mitigations block 203.0.113.7 --duration 60 --yes --json",
        "cyberledger-cli mitigations block 203.0.113.7 --incident 0190... --yes",
      ]),
    )
    .action(
      action(deps, async (ctx, [ip], options) => {
        const o = options as { incident?: string; duration?: string; yes?: boolean };
        const body = validate(
          BlockIpBodySchema,
          {
            target_ip: ip,
            incident_id: o.incident,
            duration_minutes: o.duration === undefined ? undefined : parseIntFlag(o.duration),
          },
          { target_ip: "<ip>", incident_id: "--incident", duration_minutes: "--duration" },
        );
        requireYes(o, `block ${body.target_ip}`);
        const result = await ctx.api.request("POST", "/api/v1/mitigations/block", {
          schema: ApiMitigationWithDeliveriesSchema,
          body,
        });
        ctx.print(result, renderMitigation);
      }),
    );

  mitigations
    .command("unblock")
    .description("Unblock an IP on every host.")
    .argument("<ip>", "IPv4 or IPv6 address")
    .option("--incident <id>", "link the unblock to an incident")
    .addHelpText("after", examples(["cyberledger-cli mitigations unblock 203.0.113.7 --json"]))
    .action(
      action(deps, async (ctx, [ip], options) => {
        const body = validate(
          UnblockIpBodySchema,
          { target_ip: ip, incident_id: options.incident },
          { target_ip: "<ip>", incident_id: "--incident" },
        );
        const result = await ctx.api.request("POST", "/api/v1/mitigations/unblock", {
          schema: ApiMitigationWithDeliveriesSchema,
          body,
        });
        ctx.print(result, renderMitigation);
      }),
    );
}
