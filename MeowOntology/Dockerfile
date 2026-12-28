# Cloud-Native Production Dockerfile for MeowOntology (:8050)
# Build from MeowAI-js root: docker build -f MeowOntology/Dockerfile -t meowai/meowontology:latest .

FROM node:24-slim AS builder

WORKDIR /workspace
COPY MeowCore/package.json MeowCore/package-lock.json MeowCore/tsconfig.json /workspace/MeowCore/
COPY MeowCore/src /workspace/MeowCore/src
COPY MeowOntology/package.json MeowOntology/package-lock.json MeowOntology/tsconfig.json /workspace/MeowOntology/
COPY MeowOntology/src /workspace/MeowOntology/src
COPY MeowOntology/ontology /workspace/MeowOntology/ontology

RUN cd /workspace/MeowCore \
    && npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev \
    && cd /workspace/MeowOntology \
    && npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev

FROM node:24-slim AS runtime

ENV NODE_ENV=production \
    MEOWONTOLOGY_ENVIRONMENT=production \
    MEOWONTOLOGY_SQLITE_PATH=/data/meowontology.db
RUN groupadd -g 10001 meowontology && useradd -u 10001 -g 10001 -m meowontology \
    && mkdir -p /data && chown 10001:10001 /data

WORKDIR /workspace/MeowOntology
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/package.json /workspace/MeowCore/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/dist /workspace/MeowCore/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowCore/node_modules /workspace/MeowCore/node_modules
COPY --from=builder --chown=10001:10001 /workspace/MeowOntology/package.json /workspace/MeowOntology/package.json
COPY --from=builder --chown=10001:10001 /workspace/MeowOntology/dist /workspace/MeowOntology/dist
COPY --from=builder --chown=10001:10001 /workspace/MeowOntology/ontology ./ontology
COPY --from=builder --chown=10001:10001 /workspace/MeowOntology/node_modules /workspace/MeowOntology/node_modules

USER 10001:10001
EXPOSE 8050

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8050/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8050"]
