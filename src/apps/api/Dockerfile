FROM oven/bun:1.4-slim AS builder

WORKDIR /app

COPY package.json bun.lock bunfig.toml tsconfig.base.json tsconfig.json ./
COPY src/apps/api/package.json src/apps/api/tsconfig.json src/apps/api/
COPY src/apps/dashboard/package.json src/apps/dashboard/
COPY src/apps/www/package.json src/apps/www/
COPY src/packages/contracts/package.json src/packages/contracts/tsconfig.json src/packages/contracts/
COPY src/packages/ui/package.json src/packages/ui/

RUN bun install --frozen-lockfile

COPY src/packages/contracts ./src/packages/contracts
COPY src/apps/api ./src/apps/api

RUN bun run --filter @cyberledger/api build

FROM oven/bun:1.4-slim AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=4000
ENV HOST=0.0.0.0

COPY --from=builder /app/package.json /app/bun.lock /app/bunfig.toml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/src/packages/contracts/package.json ./src/packages/contracts/package.json
COPY --from=builder /app/src/packages/contracts/node_modules ./src/packages/contracts/node_modules
COPY --from=builder /app/src/packages/contracts/dist ./src/packages/contracts/dist
COPY --from=builder /app/src/packages/contracts/src ./src/packages/contracts/src
COPY --from=builder /app/src/apps/api/package.json ./src/apps/api/package.json
COPY --from=builder /app/src/apps/api/node_modules ./src/apps/api/node_modules
COPY --from=builder /app/src/apps/api/dist ./src/apps/api/dist
COPY --from=builder /app/src/apps/api/drizzle ./src/apps/api/drizzle

USER bun
EXPOSE 4000

CMD ["bun", "src/apps/api/dist/main.js"]
