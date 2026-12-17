import {
  type ApiAllowlist,
  ApiAllowlistSchema,
  ApiCreatedKeySchema,
  ApiHealthSchema,
  ApiHostSchema,
  type ApiKeyMetadata,
  ApiKeyMetadataSchema,
  type ApiOrganizationSettings,
  ApiOrganizationSettingsSchema,
  ApiResetTelemetrySchema,
  CreateAllowlistSchema,
  CreateApiKeySchema,
  UpdateSettingsBodySchema,
  UuidSchema,
} from "@cyberledger/contracts";
import type { Command } from "commander";
import { z } from "zod";

import {
  action,
  type CliDeps,
  examples,
  parseIntFlag,
  parseJsonFlag,
  parseOnOff,
  requireYes,
  validate,
} from "../context.js";
import { fields, list } from "../output.js";

const ID_FLAG = { "": "<id>" };

function renderSettings(settings: ApiOrganizationSettings): string {
  return fields([
    ["Auto-block", settings.autoBlockEnabled ? "on" : "off"],
    ["Auto-block threshold", settings.autoBlockThreshold],
    ["Default block duration (min)", settings.defaultBlockDurationMin],
    ["Noise filter", settings.noiseFilterEnabled ? "on" : "off"],
    ["Noise filter rules", JSON.stringify(settings.noiseFilterRules)],
    ["Field mappings", JSON.stringify(settings.customFieldMappings)],
    ["Updated", settings.updatedAt],
  ]);
}

function keyRows(keys: readonly ApiKeyMetadata[]): string {
  return list(keys, "No API keys.", ["ID", "NAME", "PREFIX", "STATUS", "LAST USED"], (k) => [
    k.id,
    k.name,
    `${k.keyPrefix}…`,
    k.revokedAt ? "revoked" : "active",
    k.lastUsedAt,
  ]);
}

function allowlistRows(entries: readonly ApiAllowlist[]): string {
  return list(entries, "No allowlist entries.", ["ID", "CIDR", "LABEL", "CREATED"], (e) => [
    e.id,
    e.cidr,
    e.label,
    e.createdAt,
  ]);
}

export function registerOrganizationCommands(program: Command, deps: CliDeps): void {
  // ---- settings -------------------------------------------------------------------------------
  const settings = program
    .command("settings")
    .description("Organization SOAR and ingest settings.");

  settings
    .command("get")
    .description("Show the organization settings.")
    .addHelpText("after", examples(["cyberledger-cli settings get --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/api/v1/settings", {
          schema: ApiOrganizationSettingsSchema,
        });
        ctx.print(result, renderSettings);
      }),
    );

  settings
    .command("set")
    .description("Update one or more settings (owner/admin, write token).")
    .option("--auto-block <on|off>", "automatically block high-risk attackers")
    .option("--threshold <1-100>", "risk score at or above which auto-block fires")
    .option("--block-duration <minutes>", "default block duration (1-43200)")
    .option("--noise-filter <on|off>", "drop noisy logs before correlation")
    .option(
      "--noise-filter-rules <json>",
      'e.g. \'{"ignorePaths":["/health"],"dropLevels":["debug"]}\'',
    )
    .option("--field-mappings <json>", 'e.g. \'{"src_ip":["client_ip","remote_addr"]}\'')
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli settings set --auto-block on --threshold 85",
        "cyberledger-cli settings set --block-duration 120 --json",
        `cyberledger-cli settings set --field-mappings '{"src_ip":["client_ip"]}'`,
      ]),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        const o = options as Record<string, string | undefined>;
        const body = validate(
          UpdateSettingsBodySchema,
          {
            auto_block_enabled: o.autoBlock === undefined ? undefined : parseOnOff(o.autoBlock),
            auto_block_threshold: o.threshold === undefined ? undefined : parseIntFlag(o.threshold),
            default_block_duration_min:
              o.blockDuration === undefined ? undefined : parseIntFlag(o.blockDuration),
            noise_filter_enabled:
              o.noiseFilter === undefined ? undefined : parseOnOff(o.noiseFilter),
            noise_filter_rules:
              o.noiseFilterRules === undefined
                ? undefined
                : parseJsonFlag("--noise-filter-rules", o.noiseFilterRules),
            custom_field_mappings:
              o.fieldMappings === undefined
                ? undefined
                : parseJsonFlag("--field-mappings", o.fieldMappings),
          },
          {
            "": "settings",
            auto_block_enabled: "--auto-block",
            auto_block_threshold: "--threshold",
            default_block_duration_min: "--block-duration",
            noise_filter_enabled: "--noise-filter",
            noise_filter_rules: "--noise-filter-rules",
            custom_field_mappings: "--field-mappings",
          },
        );
        const result = await ctx.api.request("PATCH", "/api/v1/settings", {
          schema: ApiOrganizationSettingsSchema,
          body,
        });
        ctx.print(result, renderSettings);
      }),
    );

  settings
    .command("reset-telemetry")
    .description(
      "Delete ALL logs, incidents, and mitigations for the organization (requires --yes).",
    )
    .option("--yes", "confirm the irreversible deletion")
    .addHelpText("after", examples(["cyberledger-cli settings reset-telemetry --yes --json"]))
    .action(
      action(deps, async (ctx, _args, options) => {
        requireYes(options, "delete all telemetry");
        const result = await ctx.api.request("POST", "/api/v1/settings/reset-telemetry", {
          schema: ApiResetTelemetrySchema,
        });
        ctx.print(
          result,
          (r) =>
            `Deleted ${r.logsDeleted} logs, ${r.incidentsDeleted} incidents, ${r.mitigationsDeleted} mitigations.`,
        );
      }),
    );

  // ---- api keys -------------------------------------------------------------------------------
  const keys = program
    .command("keys")
    .description("Ingest API keys used by agents and log shippers.");

  keys
    .command("create")
    .description("Create an ingest API key (owner/admin). The key is printed once.")
    .requiredOption("--name <name>", "label for the key")
    .addHelpText("after", examples(["cyberledger-cli keys create --name prod-fluent-bit --json"]))
    .action(
      action(deps, async (ctx, _args, options) => {
        const body = validate(CreateApiKeySchema, { name: options.name });
        const created = await ctx.api.request("POST", "/api/v1/api-keys", {
          schema: ApiCreatedKeySchema,
          body,
        });
        ctx.print(created, (k) =>
          [
            `Created API key "${k.name}" (${k.id}).`,
            "Copy it now; it is not shown again:",
            "",
            `  ${k.apiKey}`,
          ].join("\n"),
        );
      }),
    );

  keys
    .command("list")
    .description("List ingest API keys.")
    .addHelpText("after", examples(["cyberledger-cli keys list --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/api/v1/api-keys", {
          schema: z.looseObject({ keys: z.array(ApiKeyMetadataSchema) }),
        });
        ctx.print(result, (r) => keyRows(r.keys));
      }),
    );

  keys
    .command("delete")
    .alias("revoke")
    .description("Revoke an ingest API key (owner/admin, requires --yes).")
    .argument("<id>", "API key id")
    .option("--yes", "confirm the revocation")
    .addHelpText("after", examples(["cyberledger-cli keys delete 0190... --yes"]))
    .action(
      action(deps, async (ctx, [id], options) => {
        const keyId = validate(UuidSchema, id, ID_FLAG);
        requireYes(options, `revoke API key ${keyId}`);
        const result = await ctx.api.request("DELETE", `/api/v1/api-keys/${keyId}`, {
          schema: ApiKeyMetadataSchema,
        });
        ctx.print(result, (k) => `Revoked API key "${k.name}" (${k.id}).`);
      }),
    );

  // ---- hosts ----------------------------------------------------------------------------------
  const hosts = program
    .command("hosts")
    .description("Servers reporting through the CyberLedger agent.");

  hosts
    .command("list")
    .description("List hosts.")
    .addHelpText("after", examples(["cyberledger-cli hosts list --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/api/v1/hosts", {
          schema: z.looseObject({ hosts: z.array(ApiHostSchema) }),
        });
        ctx.print(result, (r) =>
          list(
            r.hosts,
            "No hosts.",
            ["ID", "HOSTNAME", "STATUS", "IP", "AGENT", "LAST SEEN"],
            (h) => [h.id, h.hostname, h.status, h.ipAddress, h.agentVersion, h.lastSeenAt],
          ),
        );
      }),
    );

  hosts
    .command("delete")
    .description("Remove a host (owner/admin, requires --yes).")
    .argument("<id>", "host id")
    .option("--yes", "confirm the removal")
    .addHelpText("after", examples(["cyberledger-cli hosts delete 0190... --yes"]))
    .action(
      action(deps, async (ctx, [id], options) => {
        const hostId = validate(UuidSchema, id, ID_FLAG);
        requireYes(options, `delete host ${hostId}`);
        const result = await ctx.api.request("DELETE", `/api/v1/hosts/${hostId}`, {
          schema: z.looseObject({ host: ApiHostSchema }),
        });
        ctx.print(result, (r) => `Deleted host ${r.host.hostname} (${r.host.id}).`);
      }),
    );

  // ---- allowlist ------------------------------------------------------------------------------
  const allowlist = program
    .command("allowlist")
    .description("IPs and CIDR ranges that are never blocked.");

  allowlist
    .command("add")
    .description("Allowlist an IP or CIDR range (owner/admin).")
    .requiredOption("--cidr <ip-or-cidr>", "e.g. 203.0.113.7 or 10.0.0.0/8")
    .requiredOption("--label <label>", "why this range is trusted")
    .addHelpText(
      "after",
      examples(['cyberledger-cli allowlist add --cidr 10.0.0.0/8 --label "office VPN" --json']),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        // Validate with the shared schema but send the user's input; the API normalizes it.
        validate(CreateAllowlistSchema, { cidr: options.cidr, label: options.label });
        const result = await ctx.api.request("POST", "/api/v1/allowlists", {
          schema: ApiAllowlistSchema,
          body: { cidr: options.cidr, label: options.label },
        });
        ctx.print(result, (e) => `Allowlisted ${e.cidr} ("${e.label}", ${e.id}).`);
      }),
    );

  allowlist
    .command("list")
    .description("List allowlist entries.")
    .addHelpText("after", examples(["cyberledger-cli allowlist list --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/api/v1/allowlists", {
          schema: z.looseObject({ allowlists: z.array(ApiAllowlistSchema) }),
        });
        ctx.print(result, (r) => allowlistRows(r.allowlists));
      }),
    );

  allowlist
    .command("delete")
    .description("Remove an allowlist entry (owner/admin, requires --yes).")
    .argument("<id>", "allowlist entry id")
    .option("--yes", "confirm the removal")
    .addHelpText("after", examples(["cyberledger-cli allowlist delete 0190... --yes"]))
    .action(
      action(deps, async (ctx, [id], options) => {
        const entryId = validate(UuidSchema, id, ID_FLAG);
        requireYes(options, `delete allowlist entry ${entryId}`);
        const result = await ctx.api.request("DELETE", `/api/v1/allowlists/${entryId}`, {
          schema: ApiAllowlistSchema,
        });
        ctx.print(result, (e) => `Removed ${e.cidr} from the allowlist.`);
      }),
    );

  // ---- health ---------------------------------------------------------------------------------
  program
    .command("health")
    .description("Check API, database, and Redis health (no login needed).")
    .addHelpText("after", examples(["cyberledger-cli health --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/health", {
          auth: false,
          schema: ApiHealthSchema,
        });
        ctx.print(result, (h) =>
          fields([
            ["API", ctx.apiUrl],
            ["Status", h.status],
            ["Database", h.database],
            ["Redis", h.redis],
            ["Server time", h.serverTime],
          ]),
        );
      }),
    );
}
