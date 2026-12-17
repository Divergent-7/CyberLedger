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

| Area        | Commands                                                                                  |
| ----------- | ----------------------------------------------------------------------------------------- |
| Auth        | `login`, `logout`, `whoami`, `tokens create / list / revoke`                              |
| Settings    | `settings get`, `settings set`, `settings reset-telemetry --yes`                          |
| API keys    | `keys create / list / delete` (ingest keys for agents and shippers)                       |
| Hosts       | `hosts list`, `hosts delete --yes`                                                        |
| Allowlist   | `allowlist add / list / delete`                                                           |
| Incidents   | `incidents list` (filters), `incidents show <id>`, `incidents set-status <id> <status>`   |
| Logs        | `logs list` (filters: layer, IPs, host, incident, outcome, search, time range, paging)    |
| Logs export | `logs export --since <dur\|ISO> --out <file>`: every log in a range to one CSV/JSONL file |
| Mitigations | `mitigations list`, `mitigations block <ip> --yes`, `mitigations unblock <ip>`            |
| Health      | `health` (no login needed)                                                                |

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

## AI team: download lab logs

`logs export` pages through `GET /api/v1/logs` and writes every normalized log in a time range to
one file. A **read-only** token from the Lab organization is enough; ask the cyber team to create
one (`cyberledger-cli tokens create --name ai-team --scope read --expires-in-days 30`).

```sh
export CYBERLEDGER_TOKEN=clp_...            # read token, Lab organization

# Last 7 days, every layer, as CSV (the format follows the .csv extension)
cyberledger-cli logs export --since 7d --out lab-logs.csv

# One practice day of nginx logs as JSONL, with a machine-readable summary
cyberledger-cli logs export --since 2026-12-19T00:00:00Z --until 2026-12-20T00:00:00Z \
  --layer nginx --out lab-nginx.jsonl --json
# {"rows":18234,"file":"/home/you/lab-nginx.jsonl","format":"jsonl","since":"...","until":"..."}

# One attacker IP, straight into another tool
cyberledger-cli logs export --since 24h --src-ip 192.168.56.101 --format jsonl --out - | jq .rawMessage
```

```python
import json, pandas as pd

df = pd.read_csv("lab-logs.csv", parse_dates=["timestamp", "ingestedAt"])
df["rawData"] = df["rawData"].map(lambda s: json.loads(s) if isinstance(s, str) else None)
# or: pd.read_json("lab-nginx.jsonl", lines=True)
```

How it behaves:

- `--since` / `--until` take a duration back from now (`90m`, `24h`, `7d`) or an ISO-8601
  timestamp; both ends are inclusive and `--until` defaults to the moment the export starts.
- Rows come newest first. Paging uses a `(timestamp, id)` cursor, so logs that arrive during the
  export never shift pages: no row is skipped or written twice.
- CSV has one header row with the API's field names in a fixed order (`id, organizationId, hostId,
incidentId, timestamp, ingestedAt, sourceLayer, ..., rawMessage, rawData`). Fields with commas,
  quotes or line breaks are quoted, and `rawData` is a JSON string. JSONL has one log object per
  line.
- Output streams to a hidden `.<name>.<id>.partial` file next to `--out`, which is renamed only
  after the last page. A failed or interrupted run leaves no `--out` file. An existing `--out`
  file is never overwritten without `--force`.
- Rate-limited (429), 5xx and network failures are retried with backoff. Progress is drawn on
  stderr only when it is a terminal.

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
