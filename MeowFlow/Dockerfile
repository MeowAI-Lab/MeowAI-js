# Cloud-Native Production Dockerfile for MeowFlow (:8010)
# Build from MeowAI-js root: docker build -f MeowFlow/Dockerfile -t meowai/meowflow:latest .

FROM node:24-slim AS builder

WORKDIR /workspace

COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
WORKDIR /workspace/MeowCore
RUN npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev

WORKDIR /workspace/MeowFlow
COPY MeowFlow/package.json MeowFlow/package-lock.json MeowFlow/tsconfig.json MeowFlow/README.md ./
COPY MeowFlow/src ./src
COPY MeowFlow/.agents ./.agents
RUN npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund pg@^8.15.0 ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWFLOW_SQLITE_PATH=/data/meowflow.db

RUN groupadd -g 10001 meowflow && useradd -u 10001 -g 10001 -m meowflow \
    && mkdir -p /data && chown 10001:10001 /data

WORKDIR /workspace/MeowFlow
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowFlow/package.json ./
COPY --from=builder --chown=10001:10001 /workspace/MeowFlow/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowFlow/dist ./dist
COPY --from=builder --chown=10001:10001 /workspace/MeowFlow/.agents ./.agents

USER 10001:10001
EXPOSE 8010

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8010/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "0.0.0.0", "8010"]
