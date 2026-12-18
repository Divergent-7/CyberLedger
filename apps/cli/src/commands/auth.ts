import {
  ApiCreatedPersonalTokenSchema,
  ApiPersonalTokenSchema,
  type ApiWhoami,
  ApiWhoamiSchema,
  CreatePersonalTokenSchema,
  DeviceAuthCliPollResponseSchema,
  DeviceAuthStartResponseSchema,
  UuidSchema,
} from "@cyberledger/contracts";
import { type Command, Option } from "commander";
import { z } from "zod";

import { deleteCredentials, writeCredentials } from "../config.js";
import {
  action,
  CLI_VERSION,
  type CliDeps,
  type CommandContext,
  examples,
  parseIntFlag,
  requireYes,
  validate,
} from "../context.js";
import { CliError, ExitCode, usageError } from "../errors.js";
import { ApiClient } from "../http.js";
import { fields, list } from "../output.js";

const RAW_TOKEN_PATTERN = /^clp_[0-9a-f]{64}$/;
const DEFAULT_LOGIN_TIMEOUT_SEC = 600;

function renderWhoami(me: ApiWhoami): string {
  const credential =
    me.credential.kind === "session"
      ? "dashboard session"
      : `personal token ${me.credential.tokenId} (${me.credential.scope}${
          me.credential.expiresAt ? `, expires ${me.credential.expiresAt}` : ""
        })`;
  return fields([
    ["User", me.email ?? me.userId],
    ["User ID", me.userId],
    ["Organization", me.organizationName ?? me.organizationId],
    ["Organization ID", me.organizationId],
    ["Role", me.role],
    ["Credential", credential],
  ]);
}

async function whoamiWith(ctx: CommandContext, token: string): Promise<ApiWhoami> {
  const client = new ApiClient({
    apiUrl: ctx.apiUrl,
    token,
    fetch: ctx.deps.fetch,
    userAgent: `cyberledger-cli/${CLI_VERSION}`,
  });
  return client.request("GET", "/api/v1/whoami", { schema: ApiWhoamiSchema });
}

async function saveLogin(ctx: CommandContext, token: string, me: ApiWhoami): Promise<void> {
  const path = await writeCredentials(ctx.deps.configDir, {
    apiUrl: ctx.apiUrl,
    token,
    tokenId: me.credential.kind === "personal_token" ? me.credential.tokenId : null,
    organizationId: me.organizationId,
    savedAt: new Date(ctx.deps.now()).toISOString(),
  });
  ctx.print({ loggedIn: true, apiUrl: ctx.apiUrl, credentialsPath: path, whoami: me }, () =>
    [
      `Logged in to ${ctx.apiUrl} as ${me.email ?? me.userId} (${me.organizationName ?? me.organizationId}).`,
      `Credentials saved to ${path}`,
    ].join("\n"),
  );
}

async function deviceLogin(ctx: CommandContext, options: Record<string, unknown>): Promise<string> {
  const timeoutSec =
    typeof options.timeout === "string" ? parseIntFlag(options.timeout) : DEFAULT_LOGIN_TIMEOUT_SEC;
  if (!Number.isInteger(timeoutSec) || timeoutSec < 1) {
    throw usageError("--timeout must be a positive number of seconds");
  }

  const started = await ctx.api.request("POST", "/api/v1/device-auth/start", {
    auth: false,
    schema: DeviceAuthStartResponseSchema,
    body: {
      client: "cli",
      hostname: ctx.deps.hostname().slice(0, 120) || "cyberledger-cli",
      os_info: ctx.deps.osInfo().slice(0, 240),
    },
  });

  ctx.info(
    [
      `To sign in, open ${started.verification_uri_complete}`,
      `and confirm the code: ${started.user_code}`,
      "Waiting for approval...",
    ].join("\n"),
  );
  if (ctx.json) {
    ctx.deps.stderr(
      `${JSON.stringify({
        event: "device_code",
        user_code: started.user_code,
        verification_uri: started.verification_uri,
        verification_uri_complete: started.verification_uri_complete,
        expires_in: started.expires_in,
      })}\n`,
    );
  }
  if (options.browser !== false && ctx.deps.isTTY) {
    await ctx.deps.openBrowser(started.verification_uri_complete).catch(() => false);
  }

  const deadline = ctx.deps.now() + Math.min(started.expires_in, timeoutSec) * 1000;
  let intervalMs = Math.max(1, started.interval) * 1000;
  while (ctx.deps.now() < deadline) {
    await ctx.deps.sleep(intervalMs);
    let polled;
    try {
      polled = await ctx.api.request("POST", "/api/v1/device-auth/poll", {
        auth: false,
        schema: DeviceAuthCliPollResponseSchema,
        body: { device_code: started.device_code },
      });
    } catch (error: unknown) {
      // A deploy or network blip must not throw away a code the user may be approving right now.
      if (error instanceof CliError && error.exitCode === ExitCode.UNAVAILABLE) {
        ctx.info(`${error.message}; retrying until the code expires...`);
        continue;
      }
      throw error;
    }
    if (polled.status === "approved") {
      return polled.token;
    }
    if (polled.status === "denied") {
      throw new CliError("Sign-in was denied in the dashboard", {
        code: "login_denied",
        exitCode: ExitCode.AUTH,
        hint: "Run `cyberledger-cli login` again and approve the request.",
      });
    }
    if (polled.status === "expired") {
      break;
    }
    intervalMs = Math.max(1, polled.interval) * 1000;
  }
  throw new CliError("Sign-in code expired before it was approved", {
    code: "login_expired",
    exitCode: ExitCode.AUTH,
    hint: "Run `cyberledger-cli login` again, or use `login --token <token>` for headless machines.",
  });
}

export function registerAuthCommands(program: Command, deps: CliDeps): void {
  program
    .command("login")
    .description(
      "Sign in. Opens the dashboard to approve a device code, or stores a token from --token / CYBERLEDGER_TOKEN.",
    )
    .option("--no-browser", "print the sign-in URL without opening a browser")
    .option("--timeout <seconds>", "give up waiting for approval after this many seconds", "600")
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli login",
        "cyberledger-cli login --token clp_... --json",
        "CYBERLEDGER_TOKEN=clp_... cyberledger-cli login",
        "cyberledger-cli login --api-url http://localhost:4000",
      ]),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        let token: string;
        if (ctx.tokenSource === "flag" || ctx.tokenSource === "env") {
          token = ctx.token ?? "";
          if (!RAW_TOKEN_PATTERN.test(token)) {
            throw usageError(
              "That does not look like a CyberLedger personal access token (clp_ + 64 hex chars)",
              "Create one in the dashboard under API Keys → Personal access tokens.",
            );
          }
        } else {
          token = await deviceLogin(ctx, options);
        }
        await saveLogin(ctx, token, await whoamiWith(ctx, token));
      }),
    );

  program
    .command("logout")
    .description("Delete the stored credentials (and optionally revoke the token server-side).")
    .option("--revoke", "also revoke the stored token via the API")
    .addHelpText("after", examples(["cyberledger-cli logout", "cyberledger-cli logout --revoke"]))
    .action(
      action(deps, async (ctx, _args, options) => {
        let revoked = false;
        if (options.revoke) {
          if (ctx.tokenSource !== "stored" || !ctx.token) {
            throw usageError("--revoke only applies to credentials stored by `login`");
          }
          try {
            const me = await whoamiWith(ctx, ctx.token);
            if (me.credential.kind === "personal_token") {
              await ctx.api.request("DELETE", `/api/v1/personal-tokens/${me.credential.tokenId}`, {
                schema: ApiPersonalTokenSchema,
              });
              revoked = true;
            }
          } catch (error: unknown) {
            // An already-invalid token needs no revocation; still clear it locally.
            // A 403 (read-only token) means the token is still live, so keep it.
            if (!(error instanceof CliError) || error.code !== "unauthenticated") throw error;
          }
        }
        await deleteCredentials(deps.configDir);
        ctx.print({ loggedOut: true, revoked }, () =>
          revoked ? "Logged out and revoked the token." : "Logged out.",
        );
      }),
    );

  program
    .command("whoami")
    .description("Show the user, organization, role, and credential in use.")
    .addHelpText("after", examples(["cyberledger-cli whoami --json"]))
    .action(
      action(deps, async (ctx) => {
        const me = await ctx.api.request("GET", "/api/v1/whoami", { schema: ApiWhoamiSchema });
        ctx.print(me, renderWhoami);
      }),
    );

  const tokens = program
    .command("tokens")
    .description("Manage your personal access tokens (credentials for this CLI and scripts).");

  tokens
    .command("create")
    .description("Create a personal access token. The token is printed once.")
    .requiredOption("--name <name>", "label for the token")
    .addOption(
      new Option("--scope <scope>", "read: GET only; write: full access as you")
        .choices(["read", "write"])
        .default("read"),
    )
    .option("--expires-in-days <days>", "lifetime in days (1-365); omit for no expiry")
    .addHelpText(
      "after",
      examples([
        "cyberledger-cli tokens create --name ci-triage --scope read --expires-in-days 90 --json",
      ]),
    )
    .action(
      action(deps, async (ctx, _args, options) => {
        const body = validate(CreatePersonalTokenSchema, {
          name: options.name,
          scope: options.scope,
          expires_in_days:
            typeof options.expiresInDays === "string" ? parseIntFlag(options.expiresInDays) : null,
        });
        const created = await ctx.api.request("POST", "/api/v1/personal-tokens", {
          schema: ApiCreatedPersonalTokenSchema,
          body,
        });
        ctx.print(created, (token) =>
          [
            `Created ${token.scope} token "${token.name}" (${token.id}).`,
            "Copy it now; it is not shown again:",
            "",
            `  ${token.token}`,
          ].join("\n"),
        );
      }),
    );

  tokens
    .command("list")
    .description("List your personal access tokens in this organization.")
    .addHelpText("after", examples(["cyberledger-cli tokens list --json"]))
    .action(
      action(deps, async (ctx) => {
        const result = await ctx.api.request("GET", "/api/v1/personal-tokens", {
          schema: z.looseObject({ tokens: z.array(ApiPersonalTokenSchema) }),
        });
        ctx.print(result, ({ tokens: items }) =>
          list(
            items,
            "No personal tokens.",
            ["ID", "NAME", "SCOPE", "STATUS", "EXPIRES", "LAST USED"],
            (t) => [
              t.id,
              t.name,
              t.scope,
              t.revokedAt
                ? "revoked"
                : t.expiresAt && Date.parse(t.expiresAt) <= deps.now()
                  ? "expired"
                  : "active",
              t.expiresAt ?? "never",
              t.lastUsedAt,
            ],
          ),
        );
      }),
    );

  tokens
    .command("revoke")
    .description("Revoke one of your personal access tokens (requires --yes).")
    .argument("<id>", "token id")
    .option("--yes", "confirm the revocation")
    .addHelpText("after", examples(["cyberledger-cli tokens revoke 0190... --yes"]))
    .action(
      action(deps, async (ctx, [id], options) => {
        const tokenId = validate(UuidSchema, id, { "": "<id>" });
        requireYes(options, `revoke token ${tokenId}`);
        const revoked = await ctx.api.request("DELETE", `/api/v1/personal-tokens/${tokenId}`, {
          schema: ApiPersonalTokenSchema,
        });
        ctx.print(revoked, (t) => `Revoked token "${t.name}" (${t.id}).`);
      }),
    );
}
