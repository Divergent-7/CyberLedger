# cyberledger-cli

`@cyberledger/cli` is the management CLI for [CyberLedger](https://www.cyberledger.dev). It is
built for both people and AI agents:

- every command takes `--json`;
- it never prompts;
- errors carry stable codes, exit codes and hints;
- destructive actions need `--yes`.

It is separate from the `cyberledger` server agent (`apps/agent`), which runs as root on your
servers and ships logs. This CLI manages your organization from your own machine.

## Install

The package needs Node.js 20 or later. It is a single JavaScript file with no runtime
dependencies.

```sh
npm install -g @cyberledger/cli
cyberledger-cli --help
```

Or run it without installing:

```sh
npx @cyberledger/cli incidents list --json
```

## Sign in

```sh
cyberledger-cli login                    # opens the dashboard; approve the code shown
cyberledger-cli login --no-browser       # prints the URL instead (SSH sessions)
cyberledger-cli login --token clp_...    # headless: store a personal access token
cyberledger-cli whoami
cyberledger-cli logout --revoke          # delete local credentials and revoke the token
```

`login` uses the dashboard's device-code flow. When you approve it, the dashboard issues a
**personal access token** with `write` scope for your account in the active workspace.

To create tokens yourself, use the dashboard (**API Keys → Personal access tokens**) or the CLI:

```sh
cyberledger-cli tokens create --name ci-triage --scope read --expires-in-days 90 --json
```

Token scopes:

- `read` tokens can only make GET requests.
- `write` tokens act with your full role.
- Tokens are bound to one organization and stop working if you leave it.

Credentials come from the first of these that is set:

1. `--token <token>`
2. `CYBERLEDGER_TOKEN`
3. `~/.config/cyberledger-cli/credentials.json`, written by `login` with `0600` permissions. It
   respects `XDG_CONFIG_HOME` and is only used for the API URL that issued it.

The API URL comes from `--api-url`, then `CYBERLEDGER_API_URL`, then the URL saved at login. The
default is `https://api.cyberledger.dev`.

## Commands

| Area        | Commands                                                                                |
| ----------- | --------------------------------------------------------------------------------------- |
| Auth        | `login`, `logout`, `whoami`, `tokens create / list / revoke`                            |
| Settings    | `settings get`, `settings set`, `settings reset-telemetry --yes`                        |
| API keys    | `keys create / list / delete` (ingest keys for agents and shippers)                     |
| Hosts       | `hosts list`, `hosts delete --yes`                                                      |
| Allowlist   | `allowlist add / list / delete`                                                         |
| Incidents   | `incidents list` (filters), `incidents show <id>`, `incidents set-status <id> <status>` |
| Logs        | `logs list` (filters: layer, IPs, host, incident, outcome, search, time range, paging)  |
| Mitigations | `mitigations list`, `mitigations block <ip> --yes`, `mitigations unblock <ip>`          |
| Health      | `health` (no login needed)                                                              |

Every command has `--help` with examples, for instance `cyberledger-cli mitigations block --help`.
Account deletion is intentionally not available from the CLI.

## Using it from an AI agent or a script

```sh
export CYBERLEDGER_TOKEN=clp_...            # read token for triage, write token to act

cyberledger-cli incidents list --status open --severity critical --json \
  | jq -r '.incidents[].id'

cyberledger-cli incidents show "$ID" --json | jq '.incident.remediationSteps'
cyberledger-cli mitigations block 203.0.113.7 --incident "$ID" --duration 60 --yes --json
cyberledger-cli incidents set-status "$ID" mitigated --json
```

The CLI is built to be safe for agents to drive:

- **stdout carries only data.** With `--json`, stdout holds the API response object exactly as
  the API returns it (for example `{ "incidents": [...] }`). Progress messages go to stderr.
- **Errors are one JSON object on stderr:**
  `{"error":{"code":"read_only_token","message":"...","hint":"...","status":403}}`.
- **It never prompts.** A destructive command (`delete`, `revoke`, `block`, `reset-telemetry`)
  without `--yes` fails with code `confirmation_required` and makes no request.
- **Inputs are checked before sending.** Flags are validated locally against the same
  `@cyberledger/contracts` schemas the API uses, and every response is validated too. A response
  this version can't parse fails with `unexpected_response`; upgrade the CLI when you see it.

### Exit codes

| Code | Meaning                                                         |
| ---- | --------------------------------------------------------------- |
| 0    | Success                                                         |
| 1    | Unexpected error (including `unexpected_response`)              |
| 2    | Invalid flags/arguments, validation failure, or missing `--yes` |
| 3    | Not logged in, invalid/expired/revoked token, or forbidden      |
| 4    | Not found                                                       |
| 5    | Conflict (for example, blocking an allowlisted IP)              |
| 6    | API unreachable, rate-limited, or 5xx: safe to retry            |

## Development

```sh
bun test apps/cli                  # tests (HTTP mocked at the fetch boundary)
bun run build:cli                  # bundles to apps/cli/dist/cyberledger-cli.js
node apps/cli/dist/cyberledger-cli.js --api-url http://localhost:4000 health
```

### Releasing

1. Bump `version` in `apps/cli/package.json`.
2. Merge the change, then push a `cli-v<version>` tag.

`.github/workflows/release-cli.yml` then tests, bundles and publishes the package with the
`NPM_TOKEN` repository secret. The `@cyberledger` npm organization must exist before the first
publish.
