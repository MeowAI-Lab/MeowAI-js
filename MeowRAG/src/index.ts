/**
 * `@meowai/rag` — Enterprise Knowledge Retrieval & Agentic RAG Service Template (TypeScript / Node.js).
 */

export { MEOWRAG_VERSION } from "./version.js";
export { RAGSettings, type RAGSettingsInput } from "./config.js";
export {
  createOptionalPluginRegistry,
  type OptionalPluginRegistry,
} from "./plugins.js";
export * from "./domain/errors.js";
export * from "./domain/context.js";
export * from "./domain/models.js";
export * from "./domain/protocols.js";
export * from "./gateway/budget.js";
export * from "./gateway/mock-provider.js";
export * from "./gateway/openai-compat.js";
export * from "./security/kill-switch.js";
export * from "./security/pii.js";
export * from "./security/injection.js";
export * from "./security/approval.js";
export * from "./memory/write-gate.js";
export * from "./memory/store.js";
export * from "./observability/telemetry.js";
export * from "./observability/audit.js";
export * from "./data/seeding.js";
export * from "./ingestion/chunking.js";
export * from "./ingestion/embedding-guard.js";
export * from "./ingestion/security.js";
export * from "./ingestion/parsers/hybrid-parser.js";
export * from "./ingestion/parsers/external-parsers.js";
export * from "./ingestion/worker.js";
export * from "./storage/memory-store.js";
export * from "./storage/sqlite-store.js";
export * from "./storage/postgres/store.js";
export * from "./storage/redis/streams.js";
export * from "./storage/blob/local-blob.js";
export * from "./storage/adapters/graph-rag.js";
export * from "./storage/adapters/page-index.js";
export * from "./retrieval/citation-gate.js";
export * from "./retrieval/explorer.js";
export * from "./retrieval/query-intelligence.js";
export * from "./retrieval/rerank.js";
export * from "./retrieval/sql-track.js";
export * from "./evals/metrics.js";
export * from "./evals/macro-evals.js";
export * from "./harness/compaction.js";
export * from "./harness/processors.js";
export * from "./harness/router.js";
export * from "./harness/workflow.js";
export * from "./harness/loop.js";
export * from "./harness/subagent.js";
export * from "./integrations/wiki-client.js";
export * from "./transports/auth.js";
export * from "./transports/container.js";
export * from "./transports/app.js";
export * from "./transports/rest/router.js";
export * from "./transports/mcp/host-policy.js";
export * from "./transports/mcp/server.js";
