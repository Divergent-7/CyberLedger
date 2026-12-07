# API key provisioning and management

API key provisioning lets an operator mint a `cl_live_` ingestion key for an organization from the terminal via `keys:create`, and lets an organization owner or admin create, list, and revoke keys through `/api/v1/api-keys` with SHA-256 hashing in Postgres.

## Sub-features

- `keys-cli-validation` rejects missing or invalid `--org` UUIDs and invalid `--name` values with exit code `1`.
- `keys-cli-create` mints a 72-character `cl_live_` key for an existing `neon_auth.organization`, stores only its prefix and SHA-256 hash in `public.api_keys`, and prints the raw key once.
- `keys-http-auth` rejects unauthenticated calls to `/api/v1/api-keys` with HTTP `401` and enforces Neon Auth Bearer JWT + `owner`/`admin` membership on `POST` and `DELETE`.
- `keys-http-lifecycle` creates, lists (without exposing `keyHash`), and idempotently revokes organization API keys over HTTP.
- `keys-dashboard-ui` creates, copies, lists, and revokes organization API keys from `Administration → API Keys` (or inline from the `Add server` modal) on `dashboard`.

## How to get to it (user POV)

- Run `bun --filter @cyberledger/api keys:create -- --org <uuid> --name <string> [--json]` in a terminal.
- Send authenticated HTTP requests (`Authorization: Bearer <neon-auth-jwt>`, optional `x-organization-id: <uuid>`) to `POST /api/v1/api-keys`, `GET /api/v1/api-keys`, and `DELETE /api/v1/api-keys/:id` on `api`.
- Open `dashboard:/`, navigate to `API Keys` in the Administration sidebar group (or click `Add server` in the top header), and create or revoke keys.

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `api` is healthy (`$H doctor` reports `api.ok: true`).
- `public.api_keys` migration (`0000_ingestion_foundation.sql`) is applied.
- For `keys-cli-create`: an existing `neon_auth.organization` UUID is set in `$ORG_ID`. Check with `$H db-query 'SELECT id, name FROM neon_auth.organization LIMIT 5'`. If zero rows exist, report the unmet precondition (`neon_auth.organization` has no seeded org) rather than skipping silently.
- For `keys-http-lifecycle`: a valid Neon Auth JWT for an `owner` or `admin` member of `$ORG_ID` is set in `$NEON_JWT`.

- **Verify unauthenticated HTTP guard.** Call the keys list endpoint without a Bearer token. Run `$H http GET /api/v1/api-keys --service api --save api-keys/unauth-get.json`. Response status is `401` with `Missing or malformed Bearer token`.
- **Verify CLI input validation.** Invoke `keys:create` with a non-UUID `--org`. Run `$H cli --save api-keys/cli-invalid.json -- bun --filter @cyberledger/api keys:create -- --org not-a-uuid --name bad-test` (expect exit code `1` and stderr containing `Expected a valid UUID`).
- **Mint key via CLI.** Create a run-scoped key in JSON mode. Run `$H cli --save api-keys/cli-create.json -- bun --filter @cyberledger/api keys:create -- --org "$ORG_ID" --name "verify-$CYBERLEDGER_VERIFY_RUN_ID" --json`. Exit code is `0` and stdout JSON contains `id`, `organizationId`, `keyPrefix` (`cl_live_...`), and 72-character `apiKey`.
- **Confirm Postgres hash storage.** Verify the inserted row stores a 64-char hex `key_hash` and never stores the raw key. Run `$H db-query 'SELECT id, organization_id, name, key_prefix, length(key_hash) AS hash_len, revoked_at FROM public.api_keys WHERE name = $1' --params "[\"verify-$CYBERLEDGER_VERIFY_RUN_ID\"]" --save api-keys/db-key-row.json`. `rowCount` is `1`, `hash_len` is `64`, and `revoked_at` is `null`.
- **Create, list, and revoke via HTTP (when `$NEON_JWT` is available).** Run `$H http POST /api/v1/api-keys --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json "{\"name\":\"verify-http-$CYBERLEDGER_VERIFY_RUN_ID\"}" --save api-keys/http-create.json`, then `$H http GET /api/v1/api-keys --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --save api-keys/http-list.json`, then revoke the created key ID with `$H http DELETE "/api/v1/api-keys/$KEY_ID" --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --save api-keys/http-revoke.json`. Status codes are `201`, `200`, and `200`; `http-list.json` omits `keyHash`, and `http-revoke.json` has a non-null `revokedAt`.

## Gotchas

- `keys:create` validates `SELECT 1 FROM neon_auth.organization WHERE id = $1` before inserting into `public.api_keys`. On a fresh Neon branch with 0 organizations, `keys-cli-create` cannot succeed until an organization is created through Neon Auth.
- `api-keys/cli-create.json` contains the raw `apiKey` in `stdout`; keep evidence in `/tmp/cyberledger-verify-evidence/` and never commit evidence files to git.
- Organization members with role `member` can `GET /api/v1/api-keys` but receive HTTP `403` on `POST` and `DELETE`; only `owner` and `admin` roles can create or revoke keys.
- Revoking a key via `DELETE /api/v1/api-keys/:id` is idempotent (`COALESCE(revoked_at, NOW())`) and evicts `apikey:{hash}` from Redis when `REDIS_URL` is configured.
