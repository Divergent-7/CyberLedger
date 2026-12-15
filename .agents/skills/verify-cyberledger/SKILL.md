---
name: verify-cyberledger
description: "Drive and verify CyberLedger end to end across its web portal (@cyberledger/www), security console (@cyberledger/dashboard), NestJS API + BullMQ worker (@cyberledger/api), and keys:create CLI. Use when proving user-facing web flows, auth/session handoff, API contracts, database side effects, or regressions."
---

# Verify CyberLedger

Drive the real CyberLedger stack (`www`, `dashboard`, `api`, optional `worker`, and `keys:create` CLI) through `.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts`, exercise features the way a user does, verify side effects, and save surviving proof artifacts.

Before driving any feature, read [the feature verification map](./features/README.md) and follow the matching feature recipe verbatim.

## Surfaces and isolation

CyberLedger has four runtime surfaces in one Bun monorepo:

- **`www` (`@cyberledger/www`, Next.js 15, dev default `3000`, verify default `3100`)** — public landing page (`/`), interactive threat workbench (`#product`), Linux/Windows hosted installers (`/install.sh`, `/install.ps1`), email/password registration (`/signup`), sign-in (`/login`), account menu (sign out, delete account), and session routes (`/api/me`, `/api/account`, `/api/auth/[...path]`).
- **`dashboard` (`@cyberledger/dashboard`, React 19 + Vite, dev default `5173`, verify default `5273`)** — session-gated live security operations console that checks `GET ${VITE_WWW_URL}/api/me` with cookies, onboards a workspace if the user has 0 organizations, handles browser device-code pairing at `/pair`, and connects to `${VITE_API_URL}` over REST and Socket.io (`/dashboard`, including live `logs:ingested` streaming).
- **`api` (`@cyberledger/api`, NestJS 11 + Fastify, dev default `4000`, verify default `4100`)** and **`worker` (`src/worker.ts`)** — `GET /health`, `/api/v1/api-keys`, `/api/v1/device-auth/*`, `/api/v1/ingest` (`x-api-key` -> BullMQ `cyberledger-ingest`, Linux + Windows log normalizers), `/api/v1/incidents`, `/api/v1/logs`, `/api/v1/hosts`, `/api/v1/allowlists`, `/api/v1/mitigations`, `/api/v1/settings` + `/reset-telemetry`, Socket.io `/dashboard` & `/agent`, and the BullMQ ingest + SOAR worker (`cyberledger-ingest` & `cyberledger-soar`).
- **Python microservices (`services/ai`, `services/cyber/agent`)** — FastAPI two-stage AI triage + MITRE ATT&CK v15 RAG service and cross-platform Linux/Windows `cyberledger` CLI (`auth`, `status`, `test`, `allowlist`, `update`, `run`) + SOAR responder agent (`uv --directory <dir> run --extra dev pytest`).
- **Operator CLI** — `bun --filter @cyberledger/api keys:create -- --org <uuid> --name <string> [--json]`.

Isolation rules:

- **Ports & processes:** Each run uses its own `--run-id <id>` (or `CYBERLEDGER_VERIFY_RUN_ID`), allocates non-default ports starting at `api=4100`, `www=3100`, `dashboard=5273`, `cdp=9322`, and stores scratch state + a fresh headless Chromium `--user-data-dir` in `/tmp/cyberledger-verify-run-<id>/`.
- **Same-checkout `www` lock:** `next dev` shares `src/apps/www/.next/`. `control-cyberledger launch` holds `/tmp/cyberledger-verify-www-<repoHash>.lock` and refuses to double-launch `www` in the same checkout. Clean up the active run or use a separate git worktree for concurrent `www` runs.
- **Shared Neon branch:** `.env` / `.env.local` point to a live Neon Postgres branch (for example `staging`) with Managed Neon Auth (`allow_localhost: true`, email/password enabled without email verification). Never modify or delete pre-existing rows. Scope every created user, org, key, or host with your `<run-id>` (e.g., `verify-<run-id>@example.test`), and remove created test accounts via the real `Delete account` flow or `DELETE /api/account`. For destructive migration testing, switch to a disposable Neon branch first (`neon checkout verify-<run-id>`).
- **Redis dependency:** `api` boots and passes `GET /health` with `"redis": "unconfigured"` when `REDIS_URL` is absent. `worker` and `POST /api/v1/ingest` require a reachable `REDIS_URL`; without it, `worker` refuses to boot and `/api/v1/ingest` returns `503 Service Unavailable`. Never weaken a journey that requires Redis; report the unmet `REDIS_URL` precondition instead.
- **Host consistency for cookies:** Always use `http://localhost:<port>` (never `127.0.0.1`) for both `www` and `dashboard` so Better Auth cookies are shared across ports on `localhost`.

## Launch

Set a unique run ID and start the stack from the repository root:

```bash
export CYBERLEDGER_VERIFY_RUN_ID="run-$(date +%s)"
.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts launch
```

Options:

- `--services api,www,dashboard,browser` (default) — add `,worker` (or `--with-worker`) when `REDIS_URL` is configured.
- `--migrate` — runs `bun --filter @cyberledger/api db:migrate` against `DATABASE_URL_UNPOOLED` before booting `api` (needed on an empty or fresh Neon branch).
- `--api-port <N> --www-port <N> --dashboard-port <N> --cdp-port <N>` — pin explicit ports if desired.

Readiness guarantees before `launch` returns `0` and prints the run JSON:

- **`api`**: `GET http://127.0.0.1:<apiPort>/health` returns HTTP `200` with `"status": "ok"` and non-null `"database"` (and `"redis": "ok"` if `worker` was requested).
- **`worker`** (when enabled): process is alive and `logs/worker.log` contains `CyberLedger ingest worker listening on queue "cyberledger-ingest"`.
- **`www`**: `GET http://localhost:<wwwPort>/` returns `200` AND `GET http://localhost:<wwwPort>/api/me` returns `401` or `200` (proving Next.js compiled and Neon Auth middleware initialized).
- **`dashboard`**: `GET http://localhost:<dashboardPort>/` returns `200` with `<div id="root">`.
- **`browser`**: headless Chromium CDP responds at `http://127.0.0.1:<cdpPort>/json/version`.

If any service fails to become ready, `launch` terminates everything it spawned and removes the scratch state directory before exiting non-zero.

## Doctor

Run this read-only check right after `launch` and before diagnosing any failure:

```bash
.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts doctor
```

`doctor` verifies without mutating state:

1. Every PID recorded in `/tmp/cyberledger-verify-run-$CYBERLEDGER_VERIFY_RUN_ID/state.json` is alive.
2. Current `git rev-parse --short HEAD` matches the revision launched.
3. `api` `GET /health` returns `200` with `"status": "ok"` and reports `database`, `branch`, and `redis`.
4. `www` `GET /api/me` with `Origin: http://localhost:<dashboardPort>` returns `401`/`200` AND reflects `Access-Control-Allow-Origin: http://localhost:<dashboardPort>`.
5. `dashboard` `GET /` returns `200`.
6. Headless Chromium CDP `/json/version` responds and reports active page count.

Do not drive an instance if `doctor` exits non-zero.

## Drive

All commands below read `CYBERLEDGER_VERIFY_RUN_ID` (or accept `--run-id <id>`). Use URL prefixes `www:/path`, `dashboard:/path`, and `api:/path` with `browser goto` so recipes stay port-independent.

### Browser (headless Chromium over CDP)

Prefer ARIA roles and accessible names over CSS selectors or coordinates:

```bash
H=.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts

# Navigate and wait for rendered text or redirect
$H browser goto www:/signup
$H browser wait-text "Create your cyberLedger account"
$H browser wait-url "localhost:"

# Fill React controlled inputs by accessible label/name
$H browser fill --role textbox --name "Full name" --value "Verify User"
$H browser fill --role textbox --name "Work email" --value "verify-${CYBERLEDGER_VERIFY_RUN_ID}@example.test"
$H browser fill --role textbox --name "Password" --value "VerifyPass123!"

# Click buttons, links, switches, tabs, or table rows by ARIA role + accessible name
$H browser click --role button --name "Create account"
$H browser click --role switch --name "Toggle automatic blocking for risk 90 and above"
$H browser select --role combobox --name "Filter by server" --value "web-prod-02"
$H browser press --key Escape

# Capture proof artifacts (relative paths save under the run's evidence directory)
$H browser snapshot --path auth/after-signup.aria.txt
$H browser screenshot --path auth/after-signup.png
```

### HTTP API & Web Endpoints

```bash
H=.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts

$H http GET /health --service api --save api/health.json
$H http GET /api/me --service www --save www/me-unauth.json
$H http POST /api/v1/ingest --service api \
  --header "x-api-key: $RAW_API_KEY" \
  --json '{"hostname":"verify-host-01","source_layer":"linux_auth","events":["Failed password for root from 203.0.113.10 port 51234 ssh2"]}' \
  --save ingest/accepted.json
```

Sensitive headers (`Authorization`, `x-api-key`, `Cookie`) are automatically redacted in saved proof JSON.

### Operator CLI

```bash
H=.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts

$H cli --save api-keys/cli-create.json -- \
  bun --filter @cyberledger/api keys:create -- --org "$ORG_ID" --name "verify-$CYBERLEDGER_VERIFY_RUN_ID" --json
```

### Read-Only Database Side-Effect Checks

`db-query` executes inside `BEGIN TRANSACTION READ ONLY` against `DATABASE_URL`:

```bash
H=.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts

$H db-query 'SELECT id, email, name FROM neon_auth."user" WHERE email = $1' \
  --params "[\"verify-${CYBERLEDGER_VERIFY_RUN_ID}@example.test\"]" \
  --save auth/db-user-created.json
```

## Evidence

Proof artifacts are written to `/tmp/cyberledger-verify-evidence/<runId>/` (override with `CYBERLEDGER_VERIFY_EVIDENCE_DIR`). Every proof must meet these standards:

- **Real user path only:** Exercise the actual browser UI, HTTP endpoints, or CLI commands — never internal React setters, direct SQL writes to fake a user action, or test-only shortcuts.
- **Action + resulting state:** Capture both the trigger/intermediate state (for example form filled or request payload) and the resulting state after completion, not only a final screenshot.
- **Side-effect confirmation:** Pair visible UI or HTTP proof with a second independent view (reloading the page, visiting the linked app, or running a read-only `db-query` to confirm rows in `neon_auth."user"`, `public.api_keys`, `public.hosts`, or `public.normalized_logs`).
- **No silent skips or weakened journeys:** If an entry point or precondition is missing (such as `REDIS_URL` for `telemetry-ingest`, or an existing `neon_auth.organization` for `api-keys`), report the failure with the attempted command and unmet precondition.
- **Production-boundary mocks only:** Never mock Neon Auth, Postgres, or Redis inside the running app during verification.

## Cleanup

Tear down only the processes started by your run:

```bash
.agents/skills/verify-cyberledger/scripts/control-cyberledger.ts cleanup
```

What `cleanup` does:

1. Sends `SIGTERM` (escalating to `SIGKILL` after 5s) only to the process groups recorded in `/tmp/cyberledger-verify-run-<runId>/state.json` — never kills by process name.
2. Releases the `www` checkout lock if owned by `<runId>`.
3. Deletes `/tmp/cyberledger-verify-run-<runId>/` (logs, PIDs, Chrome profile).
4. **Preserves `/tmp/cyberledger-verify-evidence/<runId>/`** and prints `evidenceExists: true` with the surviving file count.

Always run `cleanup` even after a failed verification attempt so processes and ports are never stranded. Before calling `cleanup`, remove any run-scoped test user via the `Delete account` button in the `www` account menu (or `DELETE /api/account`) and revoke any test API key you created.

## Helpers

Executable script: [control-cyberledger](./scripts/control-cyberledger.ts) (`#!/usr/bin/env bun`, zero external npm dependencies beyond the workspace's `pg`).

| Command                                                                                                           | Purpose                                                                         |
| ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `control-cyberledger launch [--services ...] [--migrate] [--*-port N]`                                            | Start isolated services + headless Chromium and wait until usable               |
| `control-cyberledger doctor`                                                                                      | Read-only check of PIDs, git rev, `/health`, `/api/me` CORS, dashboard, and CDP |
| `control-cyberledger browser <goto\|wait-text\|wait-url\|click\|fill\|select\|press\|snapshot\|screenshot\|eval>` | Drive headless Chromium via CDP using ARIA roles/names                          |
| `control-cyberledger http <METHOD> <path> [--service api\|www] [--header ...] [--json ...] [--save <file>]`       | Call API/www endpoints and save redacted request/response proof                 |
| `control-cyberledger cli [--save <file>] -- <cmd...>`                                                             | Run a repo CLI command and save command, exit code, stdout, and stderr          |
| `control-cyberledger db-query <sql> [--params '<json>'] [--save <file>]`                                          | Read-only SQL transaction check for DB side effects                             |
| `control-cyberledger cleanup`                                                                                     | Stop recorded process groups, delete scratch state, preserve evidence           |

## WSL ↔ Windows interop

When driving Windows from WSL2:

- **Prevent PowerShell hangs:** Always invoke `powershell.exe -NoProfile -NonInteractive -InputFormat None -Command '...' < /dev/null`. Omitting `< /dev/null` or `-InputFormat None` causes `powershell.exe` to hang waiting on stdin.
- **Avoid nested bash + PowerShell quoting:** Stage multi-line or `$`-bearing PowerShell scripts in `/mnt/c/Users/<user>/AppData/Local/Temp/*.ps1` and run them with `-ExecutionPolicy Bypass -File "C:\Users\<user>\AppData\Local\Temp\..."`.
- **Avoid Fluent Bit loopback collisions:** WSL2's `localhostForwarding` forwards Windows `127.0.0.1:24224` into WSL when Windows has no listener on `24224`. When running agents on both WSL and Windows on the same PC, assign WSL a distinct `CYBERLEDGER_FLUENT_RELAY_PORT` (e.g. `24225`) in both `/etc/cyberledger/agent.env` and `/etc/fluent-bit/cyberledger/fluent-bit.conf`.
