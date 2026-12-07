# CyberLedger verification map

This directory is the maintained source for verifying the user-facing behavior of CyberLedger. Read the index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Set `export CYBERLEDGER_VERIFY_RUN_ID="run-$(date +%s)"` and `export H=".agents/skills/verify-cyberledger/scripts/control-cyberledger.ts"`.
- Ensure `.env` or `.env.local` has valid `DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `NEON_AUTH_BASE_URL`, `NEON_AUTH_JWKS_URL`, and `NEON_AUTH_COOKIE_SECRET` for the target Neon branch.
- Launch CyberLedger with `$H launch` (add `--migrate` on a fresh database branch; add `--with-worker` when `REDIS_URL` is configured).
- Run `$H doctor` and require `"healthy": true` with matching `gitRev`, live `api` `/health`, matching `www` CORS origin for `dashboard`, live `dashboard`, and reachable headless Chromium CDP.
- Never drive an instance that was not started by this verification run.

## Driving conventions

- Start every recipe from the baseline state unless its preconditions say otherwise.
- Prefer ARIA roles and accessible names over CSS selectors or DOM position.
- Treat every command as literal. Keep quoted accessible names, paths, and flags unchanged.
- Use `www:/path`, `dashboard:/path`, and `api:/path` prefixes with `$H browser goto`.
- Run browser actions through `$H browser`, API calls through `$H http`, operator commands through `$H cli -- <command>`, and read-only side-effect checks through `$H db-query`.
- Remove run-scoped test accounts and revoke test API keys before teardown. Do not remove proof artifacts during cleanup.

## Proof and skip reporting

- Capture the user action and the resulting state, not only the final screen.
- UI proof includes an ARIA snapshot and a PNG screenshot with CyberLedger identity and state visible.
- HTTP proof includes the redacted request, HTTP status, headers, and response body saved via `--save`.
- CLI proof includes the command, stdout, stderr, and exit code saved via `--save`.
- Mutation proof includes a second independent view (a page reload, linked surface check, or read-only `$H db-query`).
- Record the feature ID and entry point used with every artifact.
- Report an unreachable path with the attempted command and the unmet precondition.
- Do not report a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with control-cyberledger` starts with `Preconditions:` and uses labeled bullets that pair each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, stable handles, required state, commands, and observable proof.

## Features

- [Landing page and threat workbench](./landing-workbench.md) covers the public landing page, interactive attack trace replay/pause/block controls, and Linux/Windows install command copy on `www`.
- [Auth and account lifecycle](./auth-and-account.md) covers signup, login validation, Neon Auth session + JWT/org handoff (`/api/me`), account menu sign-out, and permanent account deletion on `www`.
- [Dashboard security console](./dashboard-console.md) covers the unauthenticated login redirect, workspace onboarding, live Workspace/Administration navigation, real-time `logs:ingested` Live Feed streaming, persisted Auto-Block, manual Mitigations, Allowlists/API Keys/Settings (including two-step `Reset telemetry`), and the Linux/Windows `Connect a host` modal on `dashboard`.
- [API key provisioning and management](./api-keys.md) covers minting `cl_live_` keys via `keys:create` CLI, managing organization API keys via `/api/v1/api-keys`, and the dashboard API Keys UI.
- [Telemetry ingestion and normalization](./telemetry-ingest.md) covers `POST /api/v1/ingest` batch acceptance, BullMQ worker 4-layer normalization (Linux + Windows Firewall/Security Event Log), noise filtering, live `logs:ingested` streaming, Redis IP profiles, AI/heuristic incident correlation, and Postgres persistence.
- [Incidents, forensic logs, allowlists, settings, and SOAR API](./incidents-and-soar.md) covers `/api/v1/incidents`, `/api/v1/logs`, `/api/v1/allowlists` (including `409 Conflict` lockout guard), `/api/v1/mitigations/block|unblock`, `/api/v1/settings` + `POST /api/v1/settings/reset-telemetry`, and `/api/v1/hosts`.
- [AI triage service and edge SOAR agent](./ai-and-edge-agent.md) covers the FastAPI two-stage AI triage + MITRE ATT&CK v15 RAG service (`services/ai`) and the cross-platform Linux/Windows `cyberledger` CLI + SOAR responder agent (`services/cyber/agent`).
- [Browser device-code pairing and hosted installers](./device-pairing-and-installers.md) covers `GET /install.sh` (Ubuntu/Debian), `GET /install.ps1` (Windows), `/api/v1/device-auth/*`, `cyberledger auth`, and the `dashboard:/pair` approval UI.
