# syntax=docker/dockerfile:1
FROM node:22-slim AS builder
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

COPY package.json pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/core/package.json ./packages/core/
COPY packages/server/package.json ./packages/server/
COPY packages/web/package.json ./packages/web/
COPY packages/playground/package.json ./packages/playground/
COPY packages/cli/package.json ./packages/cli/

RUN pnpm install --no-frozen-lockfile

COPY packages ./packages
RUN pnpm -r build

FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8787
ENV HOST=0.0.0.0

RUN groupadd -r hyagentgate && useradd -r -g hyagentgate hyagentgate \
  && mkdir -p /app/data && chown -R hyagentgate:hyagentgate /app

COPY --from=builder --chown=hyagentgate:hyagentgate /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder --chown=hyagentgate:hyagentgate /app/node_modules ./node_modules
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/core/package.json ./packages/core/
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/core/dist ./packages/core/dist
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/server/package.json ./packages/server/
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/server/dist ./packages/server/dist
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/server/node_modules ./packages/server/node_modules
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/web/dist ./packages/web/dist
COPY --from=builder --chown=hyagentgate:hyagentgate /app/packages/cli ./packages/cli

USER hyagentgate
EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "packages/server/dist/index.js"]
