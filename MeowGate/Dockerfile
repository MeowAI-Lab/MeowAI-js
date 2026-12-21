# Cloud-Native Production Dockerfile for MeowGate (:8095)
# Build from MeowAI-js root: docker build -f MeowGate/Dockerfile -t meowai/meowgate:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore /workspace/MeowCore
COPY MeowGate /workspace/MeowGate

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowGate && npm ci --no-audit --no-fund && npm run build

FROM node:24-slim AS runtime

ENV NODE_ENV=production
RUN groupadd -g 10001 meowgate && useradd -u 10001 -g 10001 -m meowgate \
    && mkdir -p /data && chown -R 10001:10001 /data

WORKDIR /workspace/MeowGate
COPY --from=builder --chown=10001:10001 /workspace/MeowCore /workspace/MeowCore
COPY --from=builder --chown=10001:10001 /workspace/MeowGate /workspace/MeowGate

USER 10001:10001
EXPOSE 8095

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8095/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8095"]
