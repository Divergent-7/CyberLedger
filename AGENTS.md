# CyberLedger agent rules

Run `bun run verify` before opening or updating a PR. CI runs the same command in `.github/workflows/ci.yml`. `verify` covers only TypeScript: for changes under `apps/agent`, `apps/ai`, or `tools/lab`, also run `bun run test:py` (needs `uv`), which mirrors CI's pytest jobs.

## Rule table

| Rule                                                                                                                                                                                                                      | Enforced by                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Format all source files with `bun fmt`                                                                                                                                                                                    | `bun run fmt:check` in `bun run verify` and `.github/workflows/ci.yml`                                |
| Pass type-aware lint, TypeScript checks, unit tests, and `@cyberledger/api` ESM build                                                                                                                                     | `bun run verify` and `.github/workflows/ci.yml`                                                       |
| Inject concrete NestJS services instead of single-implementation interfaces with `@Inject(Class)`                                                                                                                         | `bun lint` (`eslint/no-restricted-syntax` in `bunfig.toml`)                                           |
| Import `UuidSchema` and `ApiKeyNameSchema` from `apps/api/src/common/validation.ts` (re-exported from `@cyberledger/contracts`)                                                                                           | `bun lint` (`eslint/no-restricted-syntax` in `bunfig.toml`)                                           |
| Pass `REDIS_URL` straight to `new Redis(url, opts)` in `RedisService` instead of hand-parsing URLs or `tls.servername`                                                                                                    | `bun lint` (`eslint/no-restricted-syntax` in `bunfig.toml`) and `RedisService` constructor validation |
| Synchronize async tests on real promises instead of `Bun.sleep()`                                                                                                                                                         | `bun lint` (`eslint/no-restricted-properties` in `bunfig.toml`)                                       |
| Load Geist fonts in `@cyberledger/www` from the local `geist` package instead of `next/font/google`                                                                                                                       | `bun lint` (`eslint/no-restricted-imports` in `bunfig.toml`)                                          |
| Access each Drizzle table, `neon_auth.*` query, and Redis keyspace (`ip_profile:*`, `apikey:*`, `device_pair:*`, `throttle:*`) only from its owning domain service; do not inject `DatabaseService` in domain controllers | `bun lint` (`eslint/no-restricted-imports` and `eslint/no-restricted-syntax` in `bunfig.toml`)        |
| Use `DATABASE_URL_UNPOOLED` (non-pooler) for production Drizzle migrations                                                                                                                                                | `.github/workflows/deploy.yml`                                                                        |
| Derive API row types from Drizzle schema exports (`apps/api/src/database/schema.ts`) instead of hand-copying columns                                                                                                      | Judgment call (review)                                                                                |
| Check `apps/api/src/database/schema.ts` before writing raw SQL (`neon_auth.*` columns are camelCase; `public.*` columns are snake_case) and run ad-hoc read-only queries via `bun run db:query "<sql>" [--railway]`       | `bun run db:query` (`apps/api/src/scripts/db-query.ts`)                                               |
| Use `commander` for Node CLI flags, `ioredis` URL parsing, and single atomic SQL statements before adding custom parsers or multi-query flows                                                                             | Judgment call (review)                                                                                |
| Test real Drizzle SQL and service behavior instead of in-memory repository fakes that re-implement sorting or filtering                                                                                                   | Judgment call (review)                                                                                |

## Exceptions

Suppress a lint rule only when strictly justified using an inline disable comment with a brief reason:

```ts
// eslint-disable-next-line <rule-name> -- <reason>
```

## Deployment Rules

Pushing to `main` auto-deploys Vercel frontends (`@cyberledger/www`, `@cyberledger/dashboard`) and runs `.github/workflows/deploy.yml`: CI first, then Drizzle migrations, then the Railway services whose paths changed since their last deploy (tags `deployed-api`, `deployed-ai`) via `RAILWAY_API_TOKEN`. A red CI or failed migration blocks the Railway deploys:

| Changed path                             | Deploy action                                                                                                         |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `apps/api/**` or `packages/contracts/**` | Auto-deploys `cyberledger-api` & `cyberledger-worker` on `main` (manual: `railway up --service <name> --ci`)          |
| `apps/ai/**`                             | Auto-deploys `cyberledger-ai` on `main` (manual: `railway up ./apps/ai --path-as-root --service cyberledger-ai --ci`) |
| `apps/agent/**` (code, assets, deps)     | Bump version and publish to PyPI (tag `agent-v*` or `uv publish`); see `apps/agent/AGENTS.md`                         |
| `apps/cli/**`                            | Bump `apps/cli/package.json` version and push tag `cli-v<version>` to publish `@cyberledger/cli` to npm               |

- **Railway CLI caveats:** Deploy Railway via CLI only (never link Railway to GitHub), omit `.` in `railway up`, pipe TTY spinners when non-interactive, and bind Python services to `0.0.0.0` (Railway VM healthchecks probe IPv4).
- **When driving Windows from WSL**, follow the `WSL ↔ Windows interop` section in `.agents/skills/verify-cyberledger/SKILL.md`.
