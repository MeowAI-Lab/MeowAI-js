/**
 * @meowai/gate/sdk — Pure domain models, engines, evals & Sidecar SDK facade.
 *
 * Strictly zero static imports of `fastify`, `@modelcontextprotocol/sdk`, or `cli.ts`.
 */

export * from "./version.js";
export * from "./constants.js";
export * from "./config.js";
export * from "./domain/errors.js";
export * from "./domain/models.js";
export * from "./domain/ports.js";
export * from "./domain/protocols.js";
export * from "./observability/drift-monitor.js";
export * from "./observability/telemetry.js";
export * from "./testing/scripted.js";
export * from "./engines/structured/schema-and-repair.js";
export * from "./engines/structured/few-shot.js";
export * from "./engines/structured/tabular-codec.js";
export * from "./engines/system1/index.js";
export * from "./engines/gateway/caching.js";
export * from "./engines/gateway/budget-and-resilience.js";
export * from "./engines/routing/wiki-probe-adapter.js";
export * from "./engines/routing/router-and-pipelines.js";
export * from "./engines/ingress/index.js";
export * from "./engines/ops/degradation-and-guard.js";
export * from "./engines/extraction/document-and-vision.js";
export * from "./engines/policy/index.js";
export * from "./engines/extraction/cross-verify.js";
export * from "./engines/extraction/serious-report.js";
export * from "./engines/batch/batch-engine.js";
export * from "./engines/batch/http-providers.js";
export * from "./engines/batch/offload.js";
export * from "./engines/sidecar/gatekeeper.js";
export * from "./engines/sidecar/cheap-judge.js";
export * from "./evals/flywheel.js";
export * from "./evals/business-metrics.js";
export * from "./evals/waterfall.js";
export * from "./evals/dirty-and-hard-negatives.js";
export * from "./evals/ci-gate.js";
export * from "./surfaces/sidecar-sdk.js";
