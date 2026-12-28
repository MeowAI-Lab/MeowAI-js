/**
 * Core & Optional Plugin Protocols (Anti-Lock-in Contracts).
 */

import type { RequestContext } from "./context.js";
import type {
  Chunk,
  Document,
  GrepMatch,
  LLMRequest,
  LLMResponse,
  OutlineItem,
  ParsedPage,
  RetrievedEvidence,
  RunEvent,
} from "./models.js";

export interface ModelProvider {
  model_id: string;
  generate(request: LLMRequest): Promise<LLMResponse>;
}

export interface EmbeddingProvider {
  model_id: string;
  dimension: number;
  embed(texts: readonly string[], options: { role: "document" | "query" }): Promise<number[][]>;
}

export interface RerankerProvider {
  model_id: string;
  rerank(
    query: string,
    items: readonly RetrievedEvidence[],
    options: { topK: number },
  ): Promise<RetrievedEvidence[]>;
}

export interface DocumentStore {
  upsertDocument(
    doc: Document,
    chunks: readonly Chunk[],
    options?: { callerCtx?: RequestContext | null },
  ): Promise<void>;
  deleteDocument(ctx: RequestContext, docId: string): Promise<boolean>;
  getDocument(ctx: RequestContext, docId: string): Promise<Document | null>;
  listDocuments(
    ctx: RequestContext,
    options?: { category?: string | null; prefix?: string | null },
  ): Promise<Document[]>;
  getOutline(ctx: RequestContext, docId: string): Promise<OutlineItem[]>;
  readSection(
    ctx: RequestContext,
    docId: string,
    options?: { startLine?: number; endLine?: number | null; maxBytes?: number },
  ): Promise<[string, string | null]>;
  grepDocuments(
    ctx: RequestContext,
    pattern: string,
    options?: { docIds?: readonly string[] | null; limit?: number },
  ): Promise<GrepMatch[]>;
}

export interface VectorIndex {
  upsertChunks(
    chunks: readonly Chunk[],
    options?: { callerCtx?: RequestContext | null },
  ): Promise<void>;
  deleteDocumentChunks(ctx: RequestContext, docId: string): Promise<number>;
  searchHybrid(
    ctx: RequestContext,
    query: string,
    queryEmbedding: readonly number[] | null,
    options?: { topK?: number; category?: string | null; metadataFilter?: unknown },
  ): Promise<RetrievedEvidence[]>;
}

export interface BlobSpillStore {
  putSpill(key: string, content: string, options?: { ttlSeconds?: number }): Promise<string>;
  getSpill(spillUri: string): Promise<string | null>;
}

export interface MediaAssetStore {
  putAsset(
    tenantId: string,
    assetId: string,
    data: Buffer | Uint8Array,
    options?: { mimeType?: string; metadata?: Record<string, unknown> },
  ): Promise<[string, string | null]>;
  getAsset(tenantId: string, assetId: string): Promise<[Buffer, string] | null>;
  deleteAsset(tenantId: string, assetId: string): Promise<boolean>;
}

export interface MultimodalEmbeddingProvider {
  model_id: string;
  dimension: number;
  embedText(texts: readonly string[]): Promise<number[][]>;
  embedImage(images: ReadonlyArray<Buffer | Uint8Array>): Promise<number[][]>;
}

export interface EventStore {
  append(runId: string, eventType: string, payload: Record<string, unknown>): Promise<RunEvent>;
  replaySince(runId: string, lastSeq?: number): Promise<RunEvent[]>;
}

export interface WikiCompilerProtocol {
  compileDocument(ctx: RequestContext, doc: Document): Promise<Record<string, unknown>>;
  lint(ctx: RequestContext): Promise<Record<string, unknown>>;
  buildDocmap(ctx: RequestContext): Promise<Record<string, unknown>>;
}

export interface GraphOrTreeRetrieverProtocol {
  engine_name: string;
  indexDocument(ctx: RequestContext, doc: Document, chunks: readonly Chunk[]): Promise<void>;
  retrieve(
    ctx: RequestContext,
    query: string,
    options?: { topK?: number; category?: string | null; metadataFilter?: unknown },
  ): Promise<RetrievedEvidence[]>;
}

export interface DocumentParserProtocol {
  parser_name: string;
  parseBytes(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): Promise<[string, Record<string, unknown>]>;
}

export interface StreamingDocumentParserProtocol {
  parser_name: string;
  iterParsePages(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): AsyncIterable<ParsedPage>;
}

export interface StructuredSQLTrackProtocol {
  validateSql(sql: string): Promise<void>;
  executeReadonly(
    ctx: RequestContext,
    sql: string,
    params?: Record<string, unknown> | null,
  ): Promise<Array<Record<string, unknown>>>;
}

export interface OntologyClientProtocol {
  engine_name: string;
  searchObjects(
    ctx: RequestContext,
    query: string,
    options?: { topK?: number },
  ): Promise<Array<Record<string, unknown>>>;
  traverse(
    ctx: RequestContext,
    startObjectId: string,
    options?: { maxHops?: number; linkNames?: readonly string[] | null },
  ): Promise<Record<string, unknown>>;
  evaluateRules(ctx: RequestContext, objectId: string): Promise<Array<Record<string, unknown>>>;
  validateAction(
    ctx: RequestContext,
    input: {
      actionName: string;
      targetObjectId: string;
      params?: Record<string, unknown> | null;
    },
  ): Promise<Record<string, unknown>>;
  getSqlSchemaHints(ctx: RequestContext): Promise<Record<string, unknown>>;
  fetchOntologyVersion?(ctx: RequestContext): Promise<string | null>;
}
