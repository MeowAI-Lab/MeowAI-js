# Cloud-Native Production Dockerfile for MeowRAG (:8000, Node.js 24+ ESM)
# Build from MeowAI-js root: docker build -f MeowRAG/Dockerfile -t meowai/meowrag:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowRAG/package.json MeowRAG/package-lock.json MeowRAG/tsconfig.json /workspace/MeowRAG/
COPY MeowRAG/src /workspace/MeowRAG/src

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev \
 && cd /workspace/MeowRAG && npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev \
 && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund pg@^8.15.0 ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWRAG_SQLITE_PATH=/data/meowrag.db

RUN groupadd -g 10001 meowrag && useradd -u 10001 -g 10001 -m meowrag \
 && mkdir -p /data && chown -R 10001:10001 /data

WORKDIR /workspace/MeowRAG
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowRAG/package.json ./
COPY --from=builder --chown=10001:10001 /workspace/MeowRAG/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowRAG/dist ./dist
COPY --chown=10001:10001 MeowRAG/src/storage/postgres/schema.sql ./src/storage/postgres/schema.sql
COPY --chown=10001:10001 MeowRAG/config ./config
COPY --chown=10001:10001 MeowRAG/.agents ./.agents

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "0.0.0.0", "8000"]
