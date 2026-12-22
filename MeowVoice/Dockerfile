# Cloud-Native Production Dockerfile for MeowVoice (:8030, Node.js 24+ ESM)
# Build from MeowAI-js root: docker build -f MeowVoice/Dockerfile -t meowai/meowvoice-js:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowVoice/package.json MeowVoice/package-lock.json MeowVoice/tsconfig.json MeowVoice/README.md /workspace/MeowVoice/
COPY MeowVoice/src /workspace/MeowVoice/src

RUN cd /workspace/MeowCore && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowVoice && npm ci --no-audit --no-fund && npm run build \
    && cd /workspace/MeowCore && npm prune --omit=dev \
    && cd /workspace/MeowVoice && npm prune --omit=dev \
    && npm install --save-prod --no-package-lock --omit=dev --no-audit --no-fund ioredis@^5.6.1

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWVOICE_HOST=0.0.0.0 \
    MEOWVOICE_PORT=8030

RUN groupadd -g 10001 meowvoice \
    && useradd -u 10001 -g 10001 -m meowvoice \
    && mkdir -p /workspace/MeowCore /workspace/MeowVoice /data \
    && chown -R 10001:10001 /workspace /data

WORKDIR /workspace/MeowVoice
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowVoice/package.json /workspace/MeowVoice/README.md ./
COPY --from=builder --chown=10001:10001 /workspace/MeowVoice/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowVoice/dist ./dist

USER 10001:10001
EXPOSE 8030

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8030/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8030"]
