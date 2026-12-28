/**
 * `@meowai/rag/sdk` — Pure domain models, service container, and atomic RAG components.
 *
 * Zero static imports of `fastify`, `@modelcontextprotocol/sdk`, or `cli.ts`.
 */

export { MEOWRAG_VERSION } from "./version.js";
export {
  RAGSettings,
  type ChunkStrategyKind,
  type EmbeddingTaskTypeMode,
  type PostRetrievalRefinementMode,
  type RAGSettingsInput,
  type SynthesisModeKind,
} from "./config.js";
export {
  createOptionalPluginRegistry,
  getAllAuxRetrievers,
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
export * from "./observability/flywheel.js";
export * from "./data/seeding.js";
export * from "./ingestion/chunking.js";
export * from "./ingestion/cleaner.js";
export * from "./ingestion/embedding-guard.js";
export * from "./ingestion/enricher.js";
export * from "./ingestion/hierarchical-chunker.js";
export * from "./ingestion/image-ingestor.js";
export * from "./ingestion/reindex.js";
export * from "./ingestion/security.js";
export * from "./ingestion/semantic-chunker.js";
export * from "./ingestion/tabular-ingestor.js";
export * from "./ingestion/parsers/hybrid-parser.js";
export * from "./ingestion/parsers/table-extractors.js";
export * from "./ingestion/parsers/external-parsers.js";
export * from "./ingestion/worker.js";
export * from "./storage/memory-store.js";
export * from "./storage/sqlite-store.js";
export * from "./storage/postgres/store.js";
export * from "./storage/redis/streams.js";
export * from "./storage/blob/local-blob.js";
export * from "./storage/blob/media-store.js";
export * from "./storage/blob/s3-blob.js";
export * from "./storage/adapters/graph-rag.js";
export * from "./storage/adapters/page-index.js";
export * from "./retrieval/advanced-scoring.js";
export * from "./retrieval/bm25.js";
export * from "./retrieval/citation-gate.js";
export * from "./retrieval/explorer.js";
export * from "./retrieval/nli-gate.js";
export * from "./retrieval/post-retrieval.js";
export * from "./retrieval/query-intelligence.js";
export * from "./retrieval/query-transform.js";
export * from "./retrieval/rerank.js";
export * from "./retrieval/sql-track.js";
export * from "./retrieval/text2sql-rag.js";
export * from "./evals/metrics.js";
export * from "./evals/diagnostics.js";
export * from "./evals/macro-evals.js";
export * from "./evals/runner.js";
export * from "./evals/training-export.js";
export * from "./harness/agentic-paradigms.js";
export * from "./harness/compaction.js";
export * from "./harness/processors.js";
export * from "./harness/router.js";
export * from "./harness/workflow.js";
export * from "./harness/loop.js";
export * from "./harness/synthesizer.js";
export * from "./harness/subagent.js";
export * from "./integrations/wiki-client.js";
export * from "./integrations/external-kb.js";
export * from "./integrations/ontology-client.js";
export * from "./transports/auth.js";
export * from "./transports/container.js";
export * from "./transports/mcp/host-policy.js";
