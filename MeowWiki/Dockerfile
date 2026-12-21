# Cloud-Native Production Dockerfile for MeowWiki (:8020)
# Build from MeowAI-js root: docker build -f MeowWiki/Dockerfile -t meowai/meowwiki:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore /workspace/MeowCore
COPY MeowWiki /workspace/MeowWiki

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowWiki && npm ci --no-audit --no-fund \
    && npm install --no-save --no-audit --no-fund pg ioredis \
    && npm run build

FROM node:24-slim AS runtime

ENV NODE_ENV=production
RUN groupadd -g 10001 meowwiki && useradd -u 10001 -g 10001 -m meowwiki \
    && mkdir -p /data && chown 10001:10001 /data

WORKDIR /workspace/MeowWiki
COPY --from=builder --chown=10001:10001 /workspace/MeowCore /workspace/MeowCore
COPY --from=builder --chown=10001:10001 /workspace/MeowWiki /workspace/MeowWiki

USER 10001:10001
EXPOSE 8020

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8020/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8020"]
