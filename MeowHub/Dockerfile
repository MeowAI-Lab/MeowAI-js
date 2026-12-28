# Cloud-Native Production Dockerfile for MeowHub (:8040 Control Plane / :8041 Zero-Credential Egress Proxy)
# Build from MeowAI-js root: docker build -f MeowHub/Dockerfile -t meowai/meowhub-js:latest .

FROM node:24-slim AS builder

WORKDIR /workspace

COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
WORKDIR /workspace/MeowCore
RUN npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev

WORKDIR /workspace/MeowHub
COPY MeowHub/package.json MeowHub/package-lock.json MeowHub/tsconfig.json MeowHub/README.md ./
COPY MeowHub/src ./src
RUN npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    PORT=8040 \
    RUN_LIVE_API_CALLS=false \
    MEOWHUB_CONTROL_HOST=0.0.0.0 \
    MEOWHUB_CONTROL_PORT=8040 \
    MEOWHUB_EGRESS_PROXY_HOST=127.0.0.1 \
    MEOWHUB_EGRESS_PROXY_PORT=8041

RUN groupadd -g 10001 meowhub && useradd -u 10001 -g 10001 -m meowhub \
    && mkdir -p /data && chown -R 10001:10001 /data

WORKDIR /workspace/MeowHub
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowHub/package.json ./
COPY --from=builder --chown=10001:10001 /workspace/MeowHub/dist ./dist
COPY --from=builder --chown=10001:10001 /workspace/MeowHub/node_modules ./node_modules

USER 10001:10001
EXPOSE 8040 8041

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "const p = process.env.MEOWHUB_HEALTH_PORT || process.env.MEOWHUB_CONTROL_PORT || process.env.PORT || '8040'; fetch('http://127.0.0.1:' + p + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0"]
