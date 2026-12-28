# Cloud-Native Production Dockerfile for MeowWiki (:8020)
# Build from MeowAI-js root: docker build -f MeowWiki/Dockerfile -t meowai/meowwiki:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowWiki/package.json MeowWiki/package-lock.json MeowWiki/tsconfig.json /workspace/MeowWiki/
COPY MeowWiki/src /workspace/MeowWiki/src
COPY MeowWiki/.agents /workspace/MeowWiki/.agents
COPY MeowWiki/.agent /workspace/MeowWiki/.agent

RUN cd /workspace/MeowCore \
    && npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev \
    && cd /workspace/MeowWiki \
    && npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund pg@^8.14.0 ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWWIKI_SQLITE_PATH=/data/meowwiki.db
RUN groupadd -g 10001 meowwiki && useradd -u 10001 -g 10001 -m meowwiki \
    && mkdir -p /data && chown 10001:10001 /data

WORKDIR /workspace/MeowWiki
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/package.json /workspace/MeowWiki/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/dist /workspace/MeowWiki/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/node_modules /workspace/MeowWiki/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/.agents /workspace/MeowWiki/.agents
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/.agent /workspace/MeowWiki/.agent
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki/src/wiki/pg_schema.sql /workspace/MeowWiki/src/wiki/pg_schema.sql

USER 10001:10001
EXPOSE 8020

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8020/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8020"]
