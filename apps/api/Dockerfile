FROM oven/bun:1.4-slim AS builder

WORKDIR /app

COPY package.json bun.lock bunfig.toml tsconfig.base.json tsconfig.json ./
COPY apps/api/package.json apps/api/tsconfig.json apps/api/
COPY apps/dashboard/package.json apps/dashboard/
COPY apps/www/package.json apps/www/
COPY packages/contracts/package.json packages/contracts/tsconfig.json packages/contracts/
COPY packages/ui/package.json packages/ui/

RUN bun install --frozen-lockfile

COPY packages/contracts ./packages/contracts
COPY apps/api ./apps/api

RUN bun run --filter @cyberledger/api build

FROM oven/bun:1.4-slim AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=4000
ENV HOST=0.0.0.0

COPY --from=builder /app/package.json /app/bun.lock /app/bunfig.toml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/contracts/package.json ./packages/contracts/package.json
COPY --from=builder /app/packages/contracts/node_modules ./packages/contracts/node_modules
COPY --from=builder /app/packages/contracts/dist ./packages/contracts/dist
COPY --from=builder /app/packages/contracts/src ./packages/contracts/src
COPY --from=builder /app/apps/api/package.json ./apps/api/package.json
COPY --from=builder /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=builder /app/apps/api/dist ./apps/api/dist
COPY --from=builder /app/apps/api/drizzle ./apps/api/drizzle

USER bun
EXPOSE 4000

CMD ["bun", "apps/api/dist/main.js"]
