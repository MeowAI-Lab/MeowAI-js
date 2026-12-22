# Cloud-Native Production Dockerfile for MeowGate (:8095)
# Build from MeowAI-js root: docker build -f MeowGate/Dockerfile -t meowai/meowgate:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowGate/package.json MeowGate/package-lock.json MeowGate/tsconfig.json /workspace/MeowGate/
COPY MeowGate/src /workspace/MeowGate/src

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev \
    && cd /workspace/MeowGate && npm ci --no-audit --no-fund && npm run build && npm prune --omit=dev \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWGATE_SQLITE_PATH=/data/meowgate.db
RUN groupadd -g 10001 meowgate && useradd -u 10001 -g 10001 -m meowgate \
    && mkdir -p /data && chown -R 10001:10001 /data

WORKDIR /workspace/MeowGate
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowGate/package.json /workspace/MeowGate/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowGate/dist /workspace/MeowGate/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowGate/node_modules /workspace/MeowGate/node_modules

USER 10001:10001
EXPOSE 8095

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8095/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8095"]
