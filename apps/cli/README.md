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

| Area        | Commands                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------ |
| Auth        | `login`, `logout`, `whoami`, `tokens create / list / revoke`                               |
| Settings    | `settings get`, `settings set`, `settings reset-telemetry --yes`                           |
| API keys    | `keys create / list / delete` (ingest keys for agents and shippers)                        |
| Hosts       | `hosts list`, `hosts delete --yes`                                                         |
| Allowlist   | `allowlist add / list / delete`                                                            |
| Incidents   | `incidents list` (filters), `incidents show <id>`, `incidents set-status <id> <status>`    |
| Logs        | `logs list` (filters: layer, IPs, host, incident, outcome, search, time range, paging)     |
| Logs export | `logs export --since <dur\|ISO> --out <file>`: every log in a range to one CSV/JSONL file  |
| Lab export  | `lab export --since <dur\|ISO> --notes notes.csv --tz <zone> --out <file>`: training table |
| Mitigations | `mitigations list`, `mitigations block <ip> --yes`, `mitigations unblock <ip>`             |
| Health      | `health` (no login needed)                                                                 |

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

## AI team: build the training table

`lab export` builds the model's training table (#52, #50). The API replays the organization's
stored normalized logs through the **same per-IP profile code the app runs live** and streams one
snapshot per IP per ingest batch. The CLI labels the snapshots from the cyber team's `notes.csv`
and writes them to one file. A **read-only** token from the Lab organization is enough.

```sh
export CYBERLEDGER_TOKEN=clp_...            # read token, Lab organization

cyberledger-cli lab export --since 2026-12-19T00:00:00Z --until 2026-12-22T00:00:00Z \
  --notes notes.csv --tz Africa/Cairo \
  --out train.csv --features-out features.json --json
```

```python
import json, pandas as pd

df = pd.read_csv("train.csv", parse_dates=["ts"])
features = json.load(open("features.json"))
X, y, groups = df[features], df["label"], df["session_id"]   # GroupKFold on session_id
```

### What a row is

After every ingest batch, live triage looks at each source IP in that batch, using its profile
over the last 60 minutes (5-minute buckets). A row is that same snapshot, rebuilt from the stored
logs:

- **Batches.** These are the real ingest batches. Rows stored by one insert share an exact
  `ingested_at`, and the export groups rows by `ingested_at` and host.
- **Event time.** Each event is placed in the window by its own `timestamp`, the same way live
  places it.
- **Noise filter.** It ran before storage, so the stored logs are already what live profiled.
- **Warm-up.** Replay starts reading 65 minutes before `--since`, so the first rows already have
  full windows.

`--since` and `--until` select batches by **ingest time** and may span at most 14 days.

### Columns

| Column                         | Meaning                                                                         | Model input? |
| ------------------------------ | ------------------------------------------------------------------------------- | ------------ |
| `ip`                           | Source IP of the snapshot                                                       | **No**       |
| `ts`                           | Snapshot time: the batch's `ingested_at`, UTC with microseconds                 | **No**       |
| `session_id`                   | Attack: a stable hash of its notes row. Normal: one per row per day (in `--tz`) | **No**       |
| `label`                        | The notes `label` (`normal`, `brute_force`, `port_scan`, …), lower-cased        | Target       |
| `rule_score`                   | 0–100 rule score of the snapshot, for comparison with the model (see below)     | **No**       |
| `total_events`                 | Events from the IP in the window                                                | Yes          |
| `minutes_active`               | `max(1, (last seen − first seen) / 60 s)`                                       | Yes          |
| `events_per_min`               | `total_events / minutes_active`                                                 | Yes          |
| `firewall_blocks`              | Firewall block/deny/drop events                                                 | Yes          |
| `http_responses`               | Events with an HTTP status code                                                 | Yes          |
| `http_4xx`                     | HTTP 4xx responses                                                              | Yes          |
| `http_5xx`                     | HTTP 5xx responses                                                              | Yes          |
| `auth_failures`                | Failed logins (SSH `Failed …` / `Invalid user`, app auth failures)              | Yes          |
| `auth_successes`               | Successful logins                                                               | Yes          |
| `app_errors`                   | Custom-app failures or high/critical events                                     | Yes          |
| `error_ratio`                  | `(http_4xx + http_5xx) / http_responses`, or 0 without HTTP traffic             | Yes          |
| `distinct_layers`              | Distinct log layers (firewall, nginx, custom_app, linux_auth)                   | Yes          |
| `distinct_ports`               | Distinct destination ports (capped at 50)                                       | Yes          |
| `distinct_paths`               | Distinct HTTP paths (capped at 50)                                              | Yes          |
| `distinct_usernames`           | Distinct usernames tried (capped at 30)                                         | Yes          |
| `distinct_hosts`               | Distinct monitored hosts that saw the IP (capped at 20)                         | Yes          |
| `sensitive_probes`             | Requests with an attack payload or a sensitive path (`/.env`, SQL injection, …) | Yes          |
| `blocked_ports`                | Different ports the firewall blocked (capped at 50)                             | Yes          |
| `distinct_4xx_paths`           | Different paths that answered 4xx (capped at 50)                                | Yes          |
| `peak_4xx_5m`                  | Most 4xx responses in one 5-minute bucket                                       | Yes          |
| `login_attempts`               | Failed logins, one per password tried                                           | Yes          |
| `login_attempts_peak_1m`       | Most failed logins within 60 seconds                                            | Yes          |
| `fast_login_attempts`          | Failed logins under 1.5 s after the previous one                                | Yes          |
| `login_attempt_usernames`      | Usernames in the failed logins                                                  | Yes          |
| `login_failure_streak_minutes` | Longest run of failures without a success                                       | Yes          |

`features.json` lists the feature columns in model input order. The API builds them with
`buildFeatureRow` in `apps/api/src/correlation/profile-features.ts`, the module live model
scoring (#53) will use. **`ip`, `ts`, `session_id` and `rule_score` are not model inputs.**

**`rule_score` is the production rule score.** The export and live triage call the same TypeScript
rules (`scoreProfileHeuristic` in `apps/api/src/correlation/fallback-scorer.ts`), so the same
events get the same score in both. The rules changed when they became the only copy: do not mix
`rule_score` values from tables exported before and after that change. Export again instead.

### Labels from notes.csv

`notes.csv` has the columns `start,end,from_ip,label,tool_and_command,notes`. Times are the
attacker's local wall clock (`YYYY-MM-DD HH:MM`, seconds optional as `HH:MM:SS`) with no time zone, so `--tz` (an IANA name such
as `Africa/Cairo`) is required whenever the file has rows. Labelling happens on your machine:

| Snapshot                                                                     | Result                                      |
| ---------------------------------------------------------------------------- | ------------------------------------------- |
| From an attack row's `from_ip`, with `ts` in `[start, end + 60 min]`         | That row's `label`, `session_id` = row hash |
| Inside two attack windows of the same IP at once                             | Dropped: `overlapping_attacks`              |
| Only inside a failed attack row's window (its `notes` start with `error:`)   | Dropped: `failed_session`                   |
| From an IP with a `normal` row covering `ts` (`[start, end]`)                | `normal`, one session per row per day       |
| From an IP with attack rows, outside every attack window (and no normal row) | Dropped: `outside_attack_window`            |
| From an IP with only `normal` rows, outside all of them                      | Dropped: `outside_normal_window`            |
| From an IP that no notes row mentions                                        | Dropped: `ip_not_in_notes`                  |

An attack window takes precedence over a `normal` row that also covers the snapshot.

With `--json`, the summary gives the following (sessions are counted on the `--tz` day of each
row):

- `rowsPerLabel`;
- `sessionsPerLabelPerDay`;
- `dropped` by reason, and `ipsNotInNotes` (distinct IPs);
- `snapshots` received;
- the range (`since`, `until`, `firstTs`, `lastTs`).

### Limits

- **Output.** It is written and renamed like `logs export`: a hidden `.partial` file next to
  `--out` (and `--features-out`), renamed on success. An existing file is never overwritten
  without `--force`.
- **Memory.** The API streams NDJSON and keeps only the IPs active in the last ~65 minutes. The
  CLI holds one snapshot time at a time, so memory does not grow with the range.
- **Long ranges.** Replay is ordered, so one request is one sequential scan. After about 4
  minutes the API stops at a batch boundary and returns a resume point, and the CLI continues
  from there automatically. A broken connection is retried from the last unfinished snapshot
  time, so no row is written twice.
- **Known differences from live.** Two hosts' batches handled at the same moment by different
  workers may have reached Redis in the other order. Live's window clock is a few milliseconds
  after `ingested_at`.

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

1. Bump `version` in `apps/cli/package.json` (0.2.0 adds `lab export`).
2. Merge the change, then push a `cli-v<version>` tag.

`.github/workflows/release-cli.yml` then tests, bundles and publishes the package with the
`NPM_TOKEN` repository secret. The `@cyberledger` npm organization must exist before the first
publish.
