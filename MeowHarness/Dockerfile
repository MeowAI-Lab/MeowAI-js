# Cloud-Native Production Dockerfile for MeowHarness (:8090)
# Build from MeowAI-js root: docker build -f MeowHarness/Dockerfile -t meowai/meowharness-js:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowHarness/package.json MeowHarness/package-lock.json MeowHarness/tsconfig.json MeowHarness/README.md /workspace/MeowHarness/
COPY MeowHarness/src /workspace/MeowHarness/src
COPY MeowHarness/.agents /workspace/MeowHarness/.agents

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowHarness && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowCore && npm prune --omit=dev --no-audit --no-fund \
    && cd /workspace/MeowHarness && npm prune --omit=dev --no-audit --no-fund \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWHARNESS_HOST=0.0.0.0 \
    MEOWHARNESS_PORT=8090 \
    MEOWHARNESS_SQLITE_PATH=/data/meowharness.db

RUN groupadd -g 10001 meowharness \
    && useradd -u 10001 -g 10001 -m meowharness \
    && mkdir -p /data \
    && chown -R 10001:10001 /data

WORKDIR /workspace/MeowHarness
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package-lock.json /workspace/MeowCore/
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowHarness/package.json /workspace/MeowHarness/package-lock.json /workspace/MeowHarness/README.md ./
COPY --from=builder --chown=10001:10001 /workspace/MeowHarness/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowHarness/dist ./dist
COPY --from=builder --chown=10001:10001 /workspace/MeowHarness/.agents ./.agents

USER 10001:10001
EXPOSE 8090

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8090/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "0.0.0.0", "8090"]
