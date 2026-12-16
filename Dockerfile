# ── Stage 1: deps ──
FROM node:22-alpine AS deps
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY package.json pnpm-lock.yaml* ./
COPY prisma ./prisma/
RUN pnpm install --frozen-lockfile

# ── Stage 2: builder ──
FROM node:22-alpine AS builder
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN pnpm exec prisma generate && pnpm build && pnpm prune --prod && pnpm exec prisma generate && mkdir -p /app/keys

# ── Stage 3: runner ──
FROM node:22-alpine AS runner
RUN apk add --no-cache libc6-compat openssl tini
WORKDIR /app
RUN mkdir -p /app/keys && chown -R node:node /app/keys
COPY --chown=node:node --from=builder /app/node_modules ./node_modules
COPY --chown=node:node --from=builder /app/dist ./dist
COPY --chown=node:node --from=builder /app/prisma ./prisma
COPY --chown=node:node --from=builder /app/keys/public.key.pem* ./keys/
COPY --chown=node:node package.json ./
USER node

EXPOSE 8890
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 CMD node -e "fetch('http://127.0.0.1:8890/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "dist/server.js"]
