# CyberLedger agent rules

Run `bun run verify` before opening or updating a PR. CI runs the same command in `.github/workflows/ci.yml`.

## Rule table

| Rule                                                                                                                                                   | Enforced by                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| Format all source files with `bun fmt`                                                                                                                 | `bun run fmt:check` in `bun run verify` and `.github/workflows/ci.yml`                                     |
| Pass type-aware lint, TypeScript checks, unit tests, and `@cyberledger/api` ESM build                                                                  | `bun run verify` and `.github/workflows/ci.yml`                                                            |
| Inject concrete NestJS services instead of single-implementation interfaces with `@Inject(Class)`                                                      | `scripts/check-invariants.ts` (`no-concrete-inject`)                                                       |
| Import `UuidSchema` and `ApiKeyNameSchema` from `src/apps/api/src/common/validation.ts`                                                                | `scripts/check-invariants.ts` (`no-duplicate-uuid-schema`)                                                 |
| Pass `REDIS_URL` straight to `new Redis(url, opts)` in `RedisService` instead of hand-parsing URLs or `tls.servername`                                 | `scripts/check-invariants.ts` (`no-manual-redis-tls-servername`) and `RedisService` constructor validation |
| Synchronize async tests on real promises instead of `Bun.sleep()`                                                                                      | `scripts/check-invariants.ts` (`no-sleep-in-tests`)                                                        |
| Load Geist fonts in `@cyberledger/www` from the local `geist` package instead of `next/font/google`                                                    | `scripts/check-invariants.ts` (`no-google-fonts-in-www`)                                                   |
| Use `DATABASE_URL_UNPOOLED` (non-pooler) for production Drizzle migrations                                                                             | `.github/workflows/db-migrate.yml`                                                                         |
| Derive API row types from Drizzle schema exports (`src/apps/api/src/database/schema.ts`) instead of hand-copying columns                               | Judgment call (review)                                                                                     |
| Use Node built-ins (`node:util` `parseArgs`, `ioredis` URL parsing) and single atomic SQL statements before adding custom parsers or multi-query flows | Judgment call (review)                                                                                     |
| Test real Drizzle SQL and service behavior instead of in-memory repository fakes that re-implement sorting or filtering                                | Judgment call (review)                                                                                     |

## Exceptions

An invariant exception goes on the offending line with a reason, an expiry date, and a human approver:

```ts
// invariant-ignore <rule-id>: <reason> (expires YYYY-MM-DD, approved: <name>)
```
