/**
 * Shared zero-lock-in ServiceContainer, SessionStore (with forkSession), and Abort/Steer registry.
 *
 * Both REST+SSE and Standard MCP Server share a single ServiceContainer instance
 * so retrieval, budget, security, memory, and control-plane state are 100% unified.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  OpenAICompatibleConfig,
  Rational,
  isDevEnvironment,
  resolveLlmProviderMode,
} from "@meowai/core";

import { RAGSettings } from "../config.js";
import { DEFAULT_TENANT_ID, seedDocuments } from "../data/seeding.js";
import { RequestContext, runWithRequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import { resolveJwtSecret, resolveRuntimeEnvironment } from "./auth.js";
import { createMessage } from "../domain/models.js";
import type {
  Citation,
  Document,
  QueryRequest,
  QueryResponse,
  RetrievedEvidence,
} from "../domain/models.js";
import type {
  BlobSpillStore,
  DocumentStore,
  EmbeddingProvider,
  EventStore,
  GraphOrTreeRetrieverProtocol,
  ModelProvider,
  RerankerProvider,
  VectorIndex,
} from "../domain/protocols.js";
import {
  MockEmbeddingProvider,
  MockLLMProvider,
  MockRerankerProvider,
} from "../gateway/mock-provider.js";
import {
  HttpRAGReranker,
  OpenAICompatibleRAGEmbedding,
  OpenAICompatibleRAGModel,
} from "../gateway/openai-compat.js";
import { AgenticRAGHarness } from "../harness/loop.js";
import { System1Router } from "../harness/router.js";
import { chunkMarkdownDocument } from "../ingestion/chunking.js";
import { expandRetrievedContext } from "../ingestion/hierarchical-chunker.js";
import { buildDocumentParserFromEnv } from "../ingestion/parsers/external-parsers.js";
import { IngestionWorker, TenantIsolatedTaskQueue } from "../ingestion/worker.js";
import { RemoteOntologyClient } from "../integrations/ontology-client.js";
import { RemoteWikiHotBrainClient } from "../integrations/wiki-client.js";
import { PersistentMemoryStore } from "../memory/store.js";
import { FeedbackStore } from "../observability/flywheel.js";
import { GenAITelemetryRecorder } from "../observability/telemetry.js";
import {
  createOptionalPluginRegistry,
  getAllAuxRetrievers,
  type OptionalPluginRegistry,
} from "../plugins.js";
import { VerbatimCitationGate } from "../retrieval/citation-gate.js";
import { SafeDocumentExplorer } from "../retrieval/explorer.js";
import {
  ChunkHandleRegistry,
  QueryPlanner,
  RetrievalLedger,
  buildRetrievalQueries,
  evaluateFilterAst,
  parseFilterGroup,
} from "../retrieval/query-intelligence.js";
import {
  QueryRewriter,
  SelfQueryExtractor,
  mergeFilterGroups,
} from "../retrieval/query-transform.js";
import { SixStepRerankPipeline, rrfFuse } from "../retrieval/rerank.js";
import { SafeReadOnlySQLTrack } from "../retrieval/sql-track.js";
import { ApprovalManager, RAGPinnedKeyRegistry } from "../security/approval.js";
import { assertNoDirectInjection, scrubRevokedEvidence } from "../security/injection.js";
import { RuntimeControlPlane } from "../security/kill-switch.js";
import { DualEndPIIGateway } from "../security/pii.js";
import { LightweightGraphRAGRetriever } from "../storage/adapters/graph-rag.js";
import { PageIndexTreeRetriever } from "../storage/adapters/page-index.js";
import { LocalFileBlobSpillStore } from "../storage/blob/local-blob.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../storage/memory-store.js";
import { PostgresKnowledgeStore } from "../storage/postgres/store.js";
import { RedisEventStore } from "../storage/redis/streams.js";
import { SQLiteKnowledgeStore } from "../storage/sqlite-store.js";

export interface SessionTurn {
  turn_id: string;
  question: string;
  answer: string;
  citations: Citation[];
  run_id: string;
  created_at: string;
}

export function createSessionTurn(input: {
  turn_id?: string;
  question: string;
  answer: string;
  citations?: Citation[];
  run_id: string;
  created_at?: string;
}): SessionTurn {
  return {
    turn_id: input.turn_id ?? `turn_${crypto.randomBytes(5).toString("hex")}`,
    question: input.question,
    answer: input.answer,
    citations: input.citations ? input.citations.map((c) => ({ ...c })) : [],
    run_id: input.run_id,
    created_at: input.created_at ?? new Date().toISOString(),
  };
}

export interface SessionRecord {
  session_id: string;
  tenant_id: string;
  owner_id: string;
  title: string;
  parent_session_id: string | null;
  forked_at_turn: number | null;
  deleted: boolean;
  turns: SessionTurn[];
  created_at: string;
  updated_at: string;
}

export function createSessionRecord(input: {
  session_id?: string;
  tenant_id: string;
  owner_id: string;
  title?: string;
  parent_session_id?: string | null;
  forked_at_turn?: number | null;
  deleted?: boolean;
  turns?: SessionTurn[];
  created_at?: string;
  updated_at?: string;
}): SessionRecord {
  const nowIso = new Date().toISOString();
  return {
    session_id: input.session_id ?? `sess_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    owner_id: input.owner_id,
    title: input.title ?? "新会话",
    parent_session_id: input.parent_session_id ?? null,
    forked_at_turn: input.forked_at_turn ?? null,
    deleted: input.deleted ?? false,
    turns: input.turns ?? [],
    created_at: input.created_at ?? nowIso,
    updated_at: input.updated_at ?? nowIso,
  };
}

export class SessionStore {
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly maxSessions: number;
  private conn: DatabaseSync | null = null;

  public constructor(options: { sqlitePath?: string | null; maxSessions?: number } = {}) {
    this.maxSessions = Math.max(16, Math.trunc(options.maxSessions ?? 2000));
    if (options.sqlitePath) {
      const pathStr = options.sqlitePath;
      if (pathStr !== ":memory:") {
        fs.mkdirSync(path.dirname(pathStr), { recursive: true });
      }
      this.conn = new DatabaseSync(pathStr);
      this.conn.exec("PRAGMA busy_timeout = 5000;");
      if (pathStr !== ":memory:") {
        this.conn.exec("PRAGMA journal_mode = WAL;");
      }
      this.conn.exec(`
        CREATE TABLE IF NOT EXISTS sessions (
            tenant_id   TEXT NOT NULL,
            session_id  TEXT NOT NULL,
            payload     TEXT NOT NULL,
            updated_at  TEXT NOT NULL,
            PRIMARY KEY (tenant_id, session_id)
        );
      `);
      const rows = this.conn.prepare("SELECT payload FROM sessions").all() as Array<{
        payload: string;
      }>;
      for (const row of rows) {
        const rec = JSON.parse(String(row.payload)) as SessionRecord;
        this.sessions.set(this.key(rec.tenant_id, rec.session_id), rec);
      }
    }
  }

  private key(tenantId: string, sessionId: string): string {
    return `${tenantId}\u0000${sessionId}`;
  }

  private persist(rec: SessionRecord): void {
    if (!this.conn) {
      return;
    }
    this.conn
      .prepare(
        `
        INSERT INTO sessions (tenant_id, session_id, payload, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (tenant_id, session_id) DO UPDATE SET
            payload = excluded.payload,
            updated_at = excluded.updated_at
        `,
      )
      .run(rec.tenant_id, rec.session_id, JSON.stringify(rec), rec.updated_at);
  }

  public close(): void {
    if (this.conn) {
      this.conn.close();
      this.conn = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public getOrCreate(
    ctx: RequestContext,
    sessionId?: string | null,
    options: { title?: string } = {},
  ): SessionRecord {
    const title = options.title ?? "新会话";
    if (sessionId) {
      const existing = this.sessions.get(this.key(ctx.tenant_id, sessionId));
      if (existing) {
        if (existing.deleted || existing.owner_id !== ctx.user_id) {
          throw new TenantAccessDeniedError(
            "Session belongs to another user or has been deleted.",
          );
        }
        return existing;
      }
    }
    const rec = createSessionRecord({
      session_id: sessionId || `sess_${crypto.randomBytes(6).toString("hex")}`,
      tenant_id: ctx.tenant_id,
      owner_id: ctx.user_id,
      title: title.slice(0, 80),
    });
    this.sessions.set(this.key(ctx.tenant_id, rec.session_id), rec);
    this.evictOldestSessionsIfNeeded();
    this.persist(rec);
    return rec;
  }

  private evictOldestSessionsIfNeeded(): void {
    while (this.sessions.size > this.maxSessions) {
      const oldest = this.sessions.keys().next();
      if (oldest.done) break;
      this.sessions.delete(oldest.value);
    }
  }

  public appendTurn(ctx: RequestContext, sessionId: string, turn: SessionTurn): SessionRecord {
    const rec = this.getOrCreate(ctx, sessionId, { title: turn.question.slice(0, 40) });
    rec.turns.push(turn);
    rec.updated_at = new Date().toISOString();
    this.persist(rec);
    return rec;
  }

  public listSessions(
    ctx: RequestContext,
    options: { limit?: number; offset?: number } = {},
  ): SessionRecord[] {
    const limit = options.limit ?? 20;
    const offset = options.offset ?? 0;
    const items = [...this.sessions.values()].filter(
      (s) => s.tenant_id === ctx.tenant_id && s.owner_id === ctx.user_id && !s.deleted,
    );
    items.sort((a, b) => (a.updated_at < b.updated_at ? 1 : a.updated_at > b.updated_at ? -1 : 0));
    return items.slice(offset, offset + limit);
  }

  public getSession(ctx: RequestContext, sessionId: string): SessionRecord | null {
    const rec = this.sessions.get(this.key(ctx.tenant_id, sessionId));
    if (!rec || rec.deleted || rec.owner_id !== ctx.user_id) {
      return null;
    }
    return rec;
  }

  public async getAuthorizedHistory(
    ctx: RequestContext,
    sessionId: string,
    docStore: DocumentStore,
    options: { maxTurns?: number } = {},
  ): Promise<Array<[string, string]>> {
    const rec = this.getSession(ctx, sessionId);
    if (!rec || rec.turns.length === 0) {
      return [];
    }
    const maxTurns = Math.max(1, Math.trunc(options.maxTurns ?? 4));
    const recent = rec.turns.slice(-maxTurns);
    const referencedDocIds = new Set<string>();
    for (const turn of recent) {
      for (const cit of turn.citations) {
        if (cit.doc_id) referencedDocIds.add(cit.doc_id);
      }
    }
    const revoked = new Set<string>();
    for (const docId of referencedDocIds) {
      if ((await docStore.getDocument(ctx, docId)) === null) {
        revoked.add(docId);
      }
    }
    if (revoked.size === 0) {
      return recent.map((t) => [t.question, t.answer]);
    }
    const history: Array<[string, string]> = [];
    for (const turn of recent) {
      const turnRevoked = turn.citations.some((c) => revoked.has(c.doc_id));
      const scrubbed = scrubRevokedEvidence(
        [
          createMessage({ role: "user", content: turn.question }),
          createMessage({ role: "assistant", content: turn.answer }),
        ],
        { revokedDocIds: revoked },
      );
      let ansText = scrubbed[1]!.content;
      if (turnRevoked && ansText === turn.answer) {
        ansText = "[EVIDENCE_SCRUBBED: Access to referenced document was revoked.]";
      }
      history.push([scrubbed[0]!.content, ansText]);
    }
    return history;
  }

  public forkSession(
    ctx: RequestContext,
    sessionId: string,
    options: { upToTurn?: number | null } = {},
  ): SessionRecord | null {
    const src = this.getSession(ctx, sessionId);
    if (!src) {
      return null;
    }
    const cut =
      options.upToTurn == null
        ? src.turns.length
        : Math.max(0, Math.min(src.turns.length, options.upToTurn));
    const forked = createSessionRecord({
      tenant_id: ctx.tenant_id,
      owner_id: ctx.user_id,
      title: `${src.title} (分支)`,
      parent_session_id: src.session_id,
      forked_at_turn: cut,
      turns: src.turns.slice(0, cut).map((t) => ({
        ...t,
        citations: t.citations.map((c) => ({ ...c })),
      })),
    });
    this.sessions.set(this.key(ctx.tenant_id, forked.session_id), forked);
    this.evictOldestSessionsIfNeeded();
    this.persist(forked);
    return forked;
  }
}

export interface ContinuationTaskEntry {
  readonly tenantId: string;
  readonly userId: string;
  readonly task: Promise<QueryResponse>;
  readonly createdAt: number;
}

export class ActiveRunRegistry {
  private readonly cancelled = new Set<string>();
  private readonly abortControllers = new Map<string, AbortController>();
  private readonly steerQueues = new Map<string, string[]>();
  private readonly continuationTasks = new Map<string, ContinuationTaskEntry>();
  private readonly runOwners = new Map<string, readonly [string, string]>();
  private readonly maxTrackedRuns: number;
  private readonly maxContinuationTasks: number;
  private readonly continuationTtlMs: number;

  public constructor(
    options: {
      maxTrackedRuns?: number;
      maxContinuationTasks?: number;
      continuationTtlMs?: number;
    } = {},
  ) {
    this.maxTrackedRuns = Math.max(16, Math.trunc(options.maxTrackedRuns ?? 2000));
    this.maxContinuationTasks = Math.max(16, Math.trunc(options.maxContinuationTasks ?? 1000));
    this.continuationTtlMs = Math.max(1000, Math.trunc(options.continuationTtlMs ?? 300_000));
  }

  private evictOldestRunsIfNeeded(): void {
    while (this.runOwners.size >= this.maxTrackedRuns) {
      const oldest = this.runOwners.keys().next();
      if (oldest.done) break;
      const runId = oldest.value;
      this.runOwners.delete(runId);
      this.abortControllers.delete(runId);
      this.cancelled.delete(runId);
      this.steerQueues.delete(runId);
    }
    while (this.abortControllers.size > this.maxTrackedRuns) {
      const oldest = this.abortControllers.keys().next();
      if (oldest.done) break;
      this.abortControllers.delete(oldest.value);
    }
    while (this.cancelled.size > this.maxTrackedRuns) {
      const oldest = this.cancelled.values().next();
      if (oldest.done) break;
      this.cancelled.delete(oldest.value);
    }
    while (this.steerQueues.size > this.maxTrackedRuns) {
      const oldest = this.steerQueues.keys().next();
      if (oldest.done) break;
      this.steerQueues.delete(oldest.value);
    }
  }

  public evictExpiredContinuations(nowMs: number = Date.now()): number {
    let evicted = 0;
    for (const [tok, entry] of this.continuationTasks.entries()) {
      if (nowMs - entry.createdAt > this.continuationTtlMs) {
        this.continuationTasks.delete(tok);
        evicted += 1;
      }
    }
    return evicted;
  }

  public registerOwner(runId: string, options: { tenantId: string; userId: string }): AbortSignal {
    if (!this.runOwners.has(runId)) {
      this.evictOldestRunsIfNeeded();
      this.runOwners.set(runId, [options.tenantId, options.userId]);
    }
    return this.getAbortController(runId).signal;
  }

  public getAbortController(runId: string): AbortController {
    let ctrl = this.abortControllers.get(runId);
    if (!ctrl) {
      if (this.abortControllers.size >= this.maxTrackedRuns) {
        this.evictOldestRunsIfNeeded();
      }
      ctrl = new AbortController();
      if (this.cancelled.has(runId)) {
        ctrl.abort();
      }
      this.abortControllers.set(runId, ctrl);
    }
    return ctrl;
  }

  public getAbortSignal(runId: string): AbortSignal {
    return this.getAbortController(runId).signal;
  }

  public canAccess(runId: string, ctx: RequestContext): boolean {
    const owner = this.runOwners.get(runId);
    if (!owner) {
      return false;
    }
    const [ownerTenant, ownerUser] = owner;
    if (ownerTenant !== ctx.tenant_id) {
      return false;
    }
    return ownerUser === ctx.user_id || ctx.acl_roles.has("admin");
  }

  public requestAbort(runId: string): void {
    this.cancelled.add(runId);
    const ctrl = this.abortControllers.get(runId);
    if (ctrl && !ctrl.signal.aborted) {
      ctrl.abort();
    }
  }

  public abortAll(): void {
    for (const [runId, ctrl] of this.abortControllers.entries()) {
      this.cancelled.add(runId);
      if (!ctrl.signal.aborted) {
        ctrl.abort();
      }
    }
  }

  public isAborted(runId: string): boolean {
    const ctrl = this.abortControllers.get(runId);
    return this.cancelled.has(runId) || Boolean(ctrl?.signal.aborted);
  }

  public pushSteer(runId: string, instruction: string): number {
    const MAX_STEERS_PER_RUN = 16;
    let q = this.steerQueues.get(runId);
    if (!q) {
      q = [];
      this.steerQueues.set(runId, q);
    }
    if (q.length >= MAX_STEERS_PER_RUN) {
      q.shift();
    }
    q.push(instruction);
    return q.length;
  }

  public drainSteers(runId: string): string[] {
    const q = this.steerQueues.get(runId) ?? [];
    this.steerQueues.delete(runId);
    return q;
  }

  public registerTask(
    token: string,
    task: Promise<QueryResponse>,
    owner: { tenantId: string; userId: string },
  ): void {
    const nowMs = Date.now();
    this.evictExpiredContinuations(nowMs);
    while (this.continuationTasks.size >= this.maxContinuationTasks) {
      const oldest = this.continuationTasks.keys().next();
      if (oldest.done) break;
      this.continuationTasks.delete(oldest.value);
    }
    this.continuationTasks.set(token, {
      tenantId: owner.tenantId,
      userId: owner.userId,
      task,
      createdAt: nowMs,
    });
    void task.catch(() => {
      if (this.continuationTasks.get(token)?.task === task) {
        this.continuationTasks.delete(token);
      }
    });
  }

  public getTask(
    token: string,
    ctx?: Pick<RequestContext, "tenant_id" | "user_id"> | null,
  ): Promise<QueryResponse> | null {
    this.evictExpiredContinuations();
    const entry = this.continuationTasks.get(token);
    if (!entry) {
      return null;
    }
    if (ctx && (entry.tenantId !== ctx.tenant_id || entry.userId !== ctx.user_id)) {
      return null;
    }
    return entry.task;
  }

  public popTask(
    token: string,
    ctx?: Pick<RequestContext, "tenant_id" | "user_id"> | null,
  ): Promise<QueryResponse> | null {
    this.evictExpiredContinuations();
    const entry = this.continuationTasks.get(token);
    if (!entry) {
      return null;
    }
    if (ctx && (entry.tenantId !== ctx.tenant_id || entry.userId !== ctx.user_id)) {
      return null;
    }
    this.continuationTasks.delete(token);
    return entry.task;
  }
}

export type AuxRetrieverKind = "none" | "graph_rag" | "page_index" | "wiki_hot_brain";

export interface ServiceContainerOptions {
  docStore: DocumentStore;
  vectorIndex: VectorIndex;
  spillStore: BlobSpillStore;
  eventStore: EventStore;
  llm: ModelProvider;
  embedding: EmbeddingProvider;
  reranker: RerankerProvider;
  memoryStore: PersistentMemoryStore;
  controlPlane: RuntimeControlPlane;
  approvalManager: ApprovalManager;
  sqlTrack: SafeReadOnlySQLTrack;
  plugins: OptionalPluginRegistry;
  defaultMcpCtx?: RequestContext | null;
  mcpChunkTimeoutSeconds?: number;
  sessionStore?: SessionStore | null;
  feedbackStore?: FeedbackStore | null;
  telemetryRecorder?: GenAITelemetryRecorder | null;
  queryPlanner?: QueryPlanner | null;
  rerankPipeline?: SixStepRerankPipeline | null;
  faqCacheThreshold?: number;
  faqCacheTtlSeconds?: number;
  enablePreLlmRefusalGate?: boolean;
  enableTcRagStack?: boolean;
  enableNliGate?: boolean;
  synthesisMode?: "stuff" | "refine" | "compact" | "tree_summarize" | "auto";
  strictXmlFenceAllTools?: boolean;
  allowedEgressDomains?: readonly string[];
}

export class ServiceContainer {
  public readonly doc_store: DocumentStore;
  public readonly vector_index: VectorIndex;
  public readonly spill_store: BlobSpillStore;
  public readonly event_store: EventStore;
  public readonly llm: ModelProvider;
  public readonly embedding: EmbeddingProvider;
  public readonly reranker: RerankerProvider;
  public readonly memory_store: PersistentMemoryStore;
  public readonly control_plane: RuntimeControlPlane;
  public readonly approval_manager: ApprovalManager;
  public readonly sql_track: SafeReadOnlySQLTrack;
  public readonly plugins: OptionalPluginRegistry;
  public readonly pii_gateway: DualEndPIIGateway;
  public readonly router: System1Router;
  public readonly explorer: SafeDocumentExplorer;
  public readonly rerank_pipeline: SixStepRerankPipeline;
  public readonly sessions: SessionStore;
  public readonly telemetry: GenAITelemetryRecorder;
  public readonly flywheel: FeedbackStore;
  public readonly active_runs: ActiveRunRegistry;
  public readonly ingestion_queue: TenantIsolatedTaskQueue;
  public readonly ingestion_worker: IngestionWorker;
  public readonly harness: AgenticRAGHarness;
  public readonly default_mcp_ctx: RequestContext;
  public readonly mcp_chunk_timeout_seconds: number;
  public ready = true;
  public corpus_version = "v1";
  private started = false;
  private startupPromise: Promise<void> | null = null;
  private shutdownPromise: Promise<void> | null = null;

  public async verifyVectorProvenance(): Promise<number | null> {
    const storeLike = this.doc_store as unknown as {
      getMetaKv?: (key: string) => Promise<string | null>;
      setMetaKv?: (key: string, value: string) => Promise<void>;
    };
    if (typeof storeLike.getMetaKv !== "function" || typeof storeLike.setMetaKv !== "function") {
      return null;
    }
    const {
      VectorSpaceProvenanceGate,
      deserializeVectorSpaceFingerprint,
      serializeVectorSpaceFingerprint,
    } = await import("../ingestion/embedding-guard.js");

    const key = "vector_space_provenance_v1";
    const gate = new VectorSpaceProvenanceGate();
    const raw = await storeLike.getMetaKv(key);
    if (raw === null) {
      const fp = await gate.captureFingerprint(this.embedding);
      await storeLike.setMetaKv(key, serializeVectorSpaceFingerprint(fp));
      return 1.0;
    }
    const baseline = deserializeVectorSpaceFingerprint(raw);
    return await gate.verifyCompatible(this.embedding, baseline);
  }

  public async startup(): Promise<void> {
    if (this.started) {
      return;
    }
    if (!this.startupPromise) {
      this.startupPromise = (async () => {
        const { validateEmbeddingProvider } = await import("../ingestion/embedding-guard.js");
        await validateEmbeddingProvider(this.embedding);
        await this.verifyVectorProvenance();
        this.started = true;
      })().catch((err) => {
        this.startupPromise = null;
        throw err;
      });
    }
    await this.startupPromise;
  }

  public constructor(options: ServiceContainerOptions) {
    this.doc_store = options.docStore;
    this.vector_index = options.vectorIndex;
    this.spill_store = options.spillStore;
    this.event_store = options.eventStore;
    this.llm = options.llm;
    this.embedding = options.embedding;
    this.reranker = options.reranker;
    this.memory_store = options.memoryStore;
    this.control_plane = options.controlPlane;
    this.approval_manager = options.approvalManager;
    this.sql_track = options.sqlTrack;
    this.plugins = options.plugins;
    this.pii_gateway = new DualEndPIIGateway();
    this.router = new System1Router({
      faqThreshold: options.faqCacheThreshold ?? 0.93,
      localTtlSeconds: options.faqCacheTtlSeconds ?? 3600,
      redisTtlSeconds: options.faqCacheTtlSeconds ?? 3600,
    });
    this.explorer = new SafeDocumentExplorer(options.docStore);
    this.rerank_pipeline = options.rerankPipeline ?? new SixStepRerankPipeline(options.reranker);
    this.sessions = options.sessionStore ?? new SessionStore();
    this.telemetry = options.telemetryRecorder ?? new GenAITelemetryRecorder();
    this.flywheel = options.feedbackStore ?? new FeedbackStore();
    this.active_runs = new ActiveRunRegistry();
    this.ingestion_queue = new TenantIsolatedTaskQueue();
    const localAuxIndexers = getAllAuxRetrievers(options.plugins).filter(
      (r) => !(r instanceof RemoteWikiHotBrainClient),
    );
    this.ingestion_worker = new IngestionWorker({
      queue: this.ingestion_queue,
      parser: options.plugins.heavy_document_parser ?? buildDocumentParserFromEnv(),
      embedding: options.embedding,
      docStore: options.docStore,
      vectorIndex: options.vectorIndex,
      auxIndexers: localAuxIndexers,
    });
    this.harness = new AgenticRAGHarness({
      llm: options.llm,
      embedding: options.embedding,
      reranker: options.reranker,
      docStore: options.docStore,
      vectorIndex: options.vectorIndex,
      spillStore: options.spillStore,
      eventStore: options.eventStore,
      citationGate: new VerbatimCitationGate({
        allowedEgressDomains: options.allowedEgressDomains ?? [],
      }),
      enablePreLlmRefusalGate: options.enablePreLlmRefusalGate ?? false,
      enableTcRagStack: options.enableTcRagStack ?? false,
      enableNliGate: options.enableNliGate ?? true,
      synthesisMode: options.synthesisMode ?? "stuff",
      strictXmlFenceAllTools: options.strictXmlFenceAllTools ?? false,
      plugins: options.plugins,
      controlPlane: options.controlPlane,
      queryPlanner: options.queryPlanner ?? null,
      rerankPipeline: this.rerank_pipeline,
    });
    this.default_mcp_ctx =
      options.defaultMcpCtx ??
      new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "mcp_client",
        acl_roles: ["public", "engineer", "support"],
      });
    this.mcp_chunk_timeout_seconds = options.mcpChunkTimeoutSeconds ?? 50.0;
  }

  public static async createLocalOffline(
    options: {
      storageMode?: "memory" | "sqlite" | null;
      sqlitePath?: string | null;
      initialDocuments?: readonly Document[] | null;
      initialSkuRows?: ReadonlyArray<Record<string, unknown>> | null;
      llm?: ModelProvider | null;
      embedding?: EmbeddingProvider | null;
      federatedRetrievers?: GraphOrTreeRetrieverProtocol[] | null;
      mcpChunkTimeoutSeconds?: number;
      auxRetriever?: AuxRetrieverKind;
      remoteWikiClient?: RemoteWikiHotBrainClient | null;
      wikiBaseUrl?: string | null;
      wikiServiceToken?: string | null;
      wikiJwtSecret?: string | null;
      ontologyBaseUrl?: string | null;
    } = {},
  ): Promise<ServiceContainer> {
    const envSqlite = (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim();
    const effectiveSqlite =
      options.sqlitePath !== undefined && options.sqlitePath !== null
        ? options.sqlitePath
        : envSqlite || ":memory:";

    let effectiveMode: "memory" | "sqlite";
    if (options.storageMode) {
      effectiveMode = options.storageMode;
    } else if (options.sqlitePath != null || envSqlite) {
      effectiveMode = "sqlite";
    } else {
      effectiveMode = "memory";
    }

    let docStore: DocumentStore;
    let vectorIndex: VectorIndex;
    let eventStore: EventStore;
    let sessionStore: SessionStore;
    let memoryDbPath = ":memory:";

    if (effectiveMode === "sqlite") {
      const sq = new SQLiteKnowledgeStore(effectiveSqlite);
      docStore = sq;
      vectorIndex = sq;
      eventStore = sq;
      sessionStore = new SessionStore({ sqlitePath: effectiveSqlite });
      memoryDbPath = effectiveSqlite;
    } else {
      const mem = new InMemoryKnowledgeStore();
      docStore = mem;
      vectorIndex = mem;
      eventStore = new InMemoryEventStore();
      sessionStore = new SessionStore();
    }

    let model: ModelProvider;
    let embedding: EmbeddingProvider;
    let reranker: RerankerProvider;

    if (options.llm) {
      model = options.llm;
      embedding = options.embedding ?? new MockEmbeddingProvider();
      reranker = new MockRerankerProvider();
    } else if (resolveLlmProviderMode() === "openai_compat") {
      const cfg = OpenAICompatibleConfig.fromEnv();
      model = new OpenAICompatibleRAGModel(cfg);
      embedding = options.embedding ?? new OpenAICompatibleRAGEmbedding(cfg);
      reranker = cfg.rerankBaseUrl ? new HttpRAGReranker(cfg) : new MockRerankerProvider();
    } else {
      model = new MockLLMProvider();
      embedding = options.embedding ?? new MockEmbeddingProvider();
      reranker = new MockRerankerProvider();
    }

    const control = new RuntimeControlPlane();
    const sqlTrack = new SafeReadOnlySQLTrack({ seedRows: options.initialSkuRows ?? [] });
    const auxRetriever = options.auxRetriever ?? "none";

    let aux: GraphOrTreeRetrieverProtocol | null = null;
    if (auxRetriever === "graph_rag") {
      aux = new LightweightGraphRAGRetriever();
    } else if (auxRetriever === "page_index") {
      aux = new PageIndexTreeRetriever();
    } else if (auxRetriever === "wiki_hot_brain") {
      const runtimeEnv = resolveRuntimeEnvironment();
      const resolvedWikiJwtSecret =
        options.wikiJwtSecret !== undefined
          ? options.wikiJwtSecret
          : options.wikiBaseUrl
            ? process.env["MEOWWIKI_JWT_SECRET"]?.trim() ||
              process.env["MEOW_HMAC_SECRET"]?.trim() ||
              (!options.wikiServiceToken
                ? resolveJwtSecret({
                    envVarName: "MEOWWIKI_JWT_SECRET",
                    devFallback: "meowwiki-dev-only-hmac-secret-change-in-production-32b",
                    environment: runtimeEnv,
                  })
                : null)
            : null;
      aux =
        options.remoteWikiClient ??
        new RemoteWikiHotBrainClient({
          wikiBaseUrl: options.wikiBaseUrl ?? null,
          serviceToken: options.wikiServiceToken ?? null,
          wikiJwtSecret: resolvedWikiJwtSecret,
        });
    }

    const ontoUrl = (
      options.ontologyBaseUrl ??
      process.env["MEOWONTOLOGY_URL"] ??
      process.env["MEOWRAG_MEOWONTOLOGY_URL"] ??
      ""
    ).trim();
    const ontoClient = ontoUrl
      ? new RemoteOntologyClient({
          ontologyBaseUrl: ontoUrl,
          ontologyJwtSecret:
            process.env["MEOWONTOLOGY_JWT_SECRET"]?.trim() ||
            process.env["MEOW_HMAC_SECRET"]?.trim() ||
            null,
        })
      : null;

    const plugins = createOptionalPluginRegistry({
      wiki_compiler: null,
      graph_or_tree_retriever: aux,
      federated_retrievers: options.federatedRetrievers ?? [],
      ontology_client: ontoClient,
      heavy_document_parser: buildDocumentParserFromEnv(),
      sql_track: sqlTrack,
    });

    const container = new ServiceContainer({
      docStore,
      vectorIndex,
      spillStore: new InMemoryBlobSpillStore(),
      eventStore,
      llm: model,
      embedding,
      reranker,
      memoryStore: new PersistentMemoryStore(memoryDbPath),
      controlPlane: control,
      approvalManager: new ApprovalManager({
        registry: new RAGPinnedKeyRegistry(),
        controlPlane: control,
      }),
      sqlTrack,
      plugins,
      mcpChunkTimeoutSeconds: options.mcpChunkTimeoutSeconds ?? 50.0,
      sessionStore,
    });

    const docsToSeed = options.initialDocuments ? [...options.initialDocuments] : [];
    if (docsToSeed.length > 0) {
      await seedDocuments({
        docStore: container.doc_store,
        vectorIndex: container.vector_index,
        embedding: container.embedding,
        documents: docsToSeed,
      });
      if (aux !== null && !(aux instanceof RemoteWikiHotBrainClient)) {
        for (const doc of docsToSeed) {
          const docCtx = new RequestContext({
            tenant_id: doc.tenant_id,
            user_id: "system_seeder",
            acl_roles: [...doc.acl_roles, "public"],
          });
          await aux.indexDocument(docCtx, doc, chunkMarkdownDocument(doc));
        }
      }
    }

    return container;
  }

  public static async createFromSettings(
    settings?: RAGSettings | null,
    options: {
      auxRetriever?: AuxRetrieverKind | null;
      ensurePgSchema?: boolean;
    } = {},
  ): Promise<ServiceContainer> {
    const cfg = settings ?? RAGSettings.fromEnv();
    if (!isDevEnvironment(cfg.environment)) {
      resolveJwtSecret({
        envVarName: "MEOWRAG_JWT_SECRET",
        environment: cfg.environment,
      });
    }
    const effectiveAux: AuxRetrieverKind =
      options.auxRetriever ?? (cfg.meowwiki_url ? "wiki_hot_brain" : "none");

    if (cfg.database_url) {
      const pg = new PostgresKnowledgeStore(cfg.database_url, {
        embeddingDimension: cfg.embedding_dimension,
      });
      let eventStore: EventStore | null = null;
      try {
        await pg.open();
        if (options.ensurePgSchema) {
          await pg.ensureSchema({ embeddingDimension: cfg.embedding_dimension });
        }

        eventStore = cfg.redis_url
          ? await RedisEventStore.fromUrl(cfg.redis_url)
          : new InMemoryEventStore();

        let model: ModelProvider;
        let embedding: EmbeddingProvider;
        let reranker: RerankerProvider;
        if (resolveLlmProviderMode() === "openai_compat") {
          const llmCfg = OpenAICompatibleConfig.fromEnv();
          model = new OpenAICompatibleRAGModel(llmCfg);
          embedding = new OpenAICompatibleRAGEmbedding(llmCfg, {
            queryInstruction: cfg.embedding_query_instruction,
            documentInstruction: cfg.embedding_document_instruction,
            taskTypeMode: cfg.embedding_task_type_mode,
          });
          reranker = llmCfg.rerankBaseUrl
            ? new HttpRAGReranker(llmCfg)
            : new MockRerankerProvider();
        } else {
          model = new MockLLMProvider();
          embedding = new MockEmbeddingProvider();
          reranker = new MockRerankerProvider();
        }

        const control = new RuntimeControlPlane();
        const sqlTrack = new SafeReadOnlySQLTrack({ seedRows: [] });
        let aux: GraphOrTreeRetrieverProtocol | null = null;
        if (effectiveAux === "graph_rag") {
          aux = new LightweightGraphRAGRetriever();
        } else if (effectiveAux === "page_index") {
          aux = new PageIndexTreeRetriever();
        } else if (effectiveAux === "wiki_hot_brain" && cfg.meowwiki_url) {
          aux = new RemoteWikiHotBrainClient({
            wikiBaseUrl: cfg.meowwiki_url,
            wikiJwtSecret: resolveJwtSecret({
              envVarName: "MEOWWIKI_JWT_SECRET",
              devFallback: "meowwiki-dev-only-hmac-secret-change-in-production-32b",
              environment: cfg.environment,
            }),
          });
        }

        const ontoClient = cfg.meowontology_url
          ? new RemoteOntologyClient({
              ontologyBaseUrl: cfg.meowontology_url,
              ontologyJwtSecret:
                process.env["MEOWONTOLOGY_JWT_SECRET"]?.trim() ||
                process.env["MEOW_HMAC_SECRET"]?.trim() ||
                null,
            })
          : null;

        const plugins = createOptionalPluginRegistry({
          wiki_compiler: null,
          graph_or_tree_retriever: aux,
          ontology_client: ontoClient,
          heavy_document_parser: buildDocumentParserFromEnv(),
          sql_track: sqlTrack,
        });

        const durableSqlitePath =
          cfg.sqlite_path && cfg.sqlite_path !== ":memory:" ? cfg.sqlite_path : null;
        const spillDir =
          cfg.spill_dir ||
          process.env["MEOWRAG_SPILL_DIR"]?.trim() ||
          (durableSqlitePath ? path.join(path.dirname(durableSqlitePath), ".meowrag_spills") : null);
        const spillStore: BlobSpillStore = spillDir
          ? new LocalFileBlobSpillStore(spillDir)
          : new InMemoryBlobSpillStore();
        const memoryStore = new PersistentMemoryStore(durableSqlitePath ?? ":memory:");
        const sessions = new SessionStore({ sqlitePath: durableSqlitePath });

        const planner = new QueryPlanner({
          rewriter: new QueryRewriter(),
          selfQueryExtractor: cfg.enable_self_query ? new SelfQueryExtractor() : null,
          enableSelfQuery: cfg.enable_self_query,
        });
        const rerankPipe = new SixStepRerankPipeline(reranker, {
          rerankCandidatePool: cfg.rerank_candidate_pool,
          enablePreRerankDedup: cfg.enable_pre_rerank_dedup,
          refinementMode: cfg.post_retrieval_refinement,
          maxChunksPerDoc: cfg.max_chunks_per_doc,
          enableContextualCompression: cfg.enable_contextual_compression,
          compressionTriggerTokens: cfg.compression_trigger_tokens,
        });

        return new ServiceContainer({
          docStore: pg,
          vectorIndex: pg,
          spillStore,
          eventStore,
          llm: model,
          embedding,
          reranker,
          memoryStore,
          sessionStore: sessions,
          controlPlane: control,
          approvalManager: new ApprovalManager({
            registry: new RAGPinnedKeyRegistry(),
            controlPlane: control,
          }),
          sqlTrack,
          plugins,
          queryPlanner: planner,
          rerankPipeline: rerankPipe,
          faqCacheThreshold: cfg.faq_cache_threshold,
          faqCacheTtlSeconds: cfg.faq_cache_ttl_seconds,
          enablePreLlmRefusalGate: cfg.enable_pre_llm_refusal_gate,
          enableTcRagStack: cfg.enable_tc_rag_stack,
          enableNliGate: cfg.enable_nli_faithfulness_gate,
          synthesisMode: cfg.synthesis_mode,
          strictXmlFenceAllTools: cfg.strict_xml_fence_all_tools,
          allowedEgressDomains: cfg.allowed_egress_domains
            .split(",")
            .map((d) => d.trim())
            .filter(Boolean),
        });
      } catch (err) {
        if (eventStore && "close" in eventStore && typeof eventStore.close === "function") {
          await (eventStore as { close: () => Promise<void> }).close().catch(() => undefined);
        }
        await pg.close().catch(() => undefined);
        throw err;
      }
    }

    // SQLite / Memory mode: preserve ALL RAGSettings security & pipeline configuration
    const effectiveSqlite = cfg.sqlite_path ? cfg.sqlite_path : ":memory:";
    const isSqlite = Boolean(cfg.sqlite_path);

    let docStore: DocumentStore;
    let vectorIndex: VectorIndex;
    let eventStore: EventStore;
    let sessionStore: SessionStore;
    let memoryDbPath = ":memory:";

    if (isSqlite) {
      const sq = new SQLiteKnowledgeStore(effectiveSqlite);
      docStore = sq;
      vectorIndex = sq;
      eventStore = cfg.redis_url ? await RedisEventStore.fromUrl(cfg.redis_url) : sq;
      sessionStore = new SessionStore({ sqlitePath: effectiveSqlite });
      memoryDbPath = effectiveSqlite;
    } else {
      const mem = new InMemoryKnowledgeStore();
      docStore = mem;
      vectorIndex = mem;
      eventStore = cfg.redis_url
        ? await RedisEventStore.fromUrl(cfg.redis_url)
        : new InMemoryEventStore();
      sessionStore = new SessionStore();
    }

    let model: ModelProvider;
    let embedding: EmbeddingProvider;
    let reranker: RerankerProvider;
    if (resolveLlmProviderMode() === "openai_compat") {
      const llmCfg = OpenAICompatibleConfig.fromEnv();
      model = new OpenAICompatibleRAGModel(llmCfg);
      embedding = new OpenAICompatibleRAGEmbedding(llmCfg, {
        queryInstruction: cfg.embedding_query_instruction,
        documentInstruction: cfg.embedding_document_instruction,
        taskTypeMode: cfg.embedding_task_type_mode,
      });
      reranker = llmCfg.rerankBaseUrl ? new HttpRAGReranker(llmCfg) : new MockRerankerProvider();
    } else {
      model = new MockLLMProvider();
      embedding = new MockEmbeddingProvider();
      reranker = new MockRerankerProvider();
    }

    const control = new RuntimeControlPlane();
    const sqlTrack = new SafeReadOnlySQLTrack({ seedRows: [] });
    let aux: GraphOrTreeRetrieverProtocol | null = null;
    if (effectiveAux === "graph_rag") {
      aux = new LightweightGraphRAGRetriever();
    } else if (effectiveAux === "page_index") {
      aux = new PageIndexTreeRetriever();
    } else if (effectiveAux === "wiki_hot_brain" && cfg.meowwiki_url) {
      aux = new RemoteWikiHotBrainClient({
        wikiBaseUrl: cfg.meowwiki_url,
        wikiJwtSecret: resolveJwtSecret({
          envVarName: "MEOWWIKI_JWT_SECRET",
          devFallback: "meowwiki-dev-only-hmac-secret-change-in-production-32b",
          environment: cfg.environment,
        }),
      });
    }

    const ontoClient = cfg.meowontology_url
      ? new RemoteOntologyClient({
          ontologyBaseUrl: cfg.meowontology_url,
          ontologyJwtSecret:
            process.env["MEOWONTOLOGY_JWT_SECRET"]?.trim() ||
            process.env["MEOW_HMAC_SECRET"]?.trim() ||
            null,
        })
      : null;

    const plugins = createOptionalPluginRegistry({
      wiki_compiler: null,
      graph_or_tree_retriever: aux,
      ontology_client: ontoClient,
      heavy_document_parser: buildDocumentParserFromEnv(),
      sql_track: sqlTrack,
    });

    const durableSqlitePath =
      cfg.sqlite_path && cfg.sqlite_path !== ":memory:" ? cfg.sqlite_path : null;
    const spillDir =
      cfg.spill_dir ||
      process.env["MEOWRAG_SPILL_DIR"]?.trim() ||
      (durableSqlitePath ? path.join(path.dirname(durableSqlitePath), ".meowrag_spills") : null);
    const spillStore: BlobSpillStore = spillDir
      ? new LocalFileBlobSpillStore(spillDir)
      : new InMemoryBlobSpillStore();

    const planner = new QueryPlanner({
      rewriter: new QueryRewriter(),
      selfQueryExtractor: cfg.enable_self_query ? new SelfQueryExtractor() : null,
      enableSelfQuery: cfg.enable_self_query,
    });
    const rerankPipe = new SixStepRerankPipeline(reranker, {
      rerankCandidatePool: cfg.rerank_candidate_pool,
      enablePreRerankDedup: cfg.enable_pre_rerank_dedup,
      refinementMode: cfg.post_retrieval_refinement,
      maxChunksPerDoc: cfg.max_chunks_per_doc,
      enableContextualCompression: cfg.enable_contextual_compression,
      compressionTriggerTokens: cfg.compression_trigger_tokens,
    });

    return new ServiceContainer({
      docStore,
      vectorIndex,
      spillStore,
      eventStore,
      llm: model,
      embedding,
      reranker,
      memoryStore: new PersistentMemoryStore(memoryDbPath),
      sessionStore,
      controlPlane: control,
      approvalManager: new ApprovalManager({
        registry: new RAGPinnedKeyRegistry(),
        controlPlane: control,
      }),
      sqlTrack,
      plugins,
      queryPlanner: planner,
      rerankPipeline: rerankPipe,
      faqCacheThreshold: cfg.faq_cache_threshold,
      faqCacheTtlSeconds: cfg.faq_cache_ttl_seconds,
      enablePreLlmRefusalGate: cfg.enable_pre_llm_refusal_gate,
      enableTcRagStack: cfg.enable_tc_rag_stack,
      enableNliGate: cfg.enable_nli_faithfulness_gate,
      synthesisMode: cfg.synthesis_mode,
      strictXmlFenceAllTools: cfg.strict_xml_fence_all_tools,
      allowedEgressDomains: cfg.allowed_egress_domains
        .split(",")
        .map((d) => d.trim())
        .filter(Boolean),
    });
  }

  public async executeQuery(
    ctx: RequestContext,
    req: QueryRequest,
    options: {
      emitCompleted?: boolean;
      sessionId?: string | null;
      isPersonalized?: boolean;
      conversationHistory?: ReadonlyArray<readonly [string, string]>;
    } = {},
  ): Promise<QueryResponse> {
    const emitCompleted = options.emitCompleted ?? true;
    this.control_plane.assertServiceAvailable();
    // Stage 4: Always run direct injection / BiDi guard BEFORE FAQ cache short-circuit!
    assertNoDirectInjection(req.question);
    const signal = this.active_runs.registerOwner(ctx.run_id, {
      tenantId: ctx.tenant_id,
      userId: ctx.user_id,
    });
    const t0 = performance.now();

    let history: Array<readonly [string, string]> = [...(options.conversationHistory ?? [])];
    if (options.sessionId && history.length === 0) {
      history = await this.sessions.getAuthorizedHistory(ctx, options.sessionId, this.doc_store);
    }
    const effectivePersonalized =
      Boolean(options.isPersonalized) || Boolean(options.sessionId) || history.length > 0;

    const route = await this.router.routeAsync(ctx, req.question, {
      corpusVersion: this.corpus_version,
      isPersonalized: effectivePersonalized,
      categoryFilter: req.category_filter,
      metadataFilter: req.metadata_filter,
    });

    // 0-Token Entity-Guarded Public FAQ Short-Circuit
    if (route.route === "faq_cache_hit" && route.matched_faq !== null) {
      await this.event_store.append(ctx.run_id, "plan_updated", { route: "faq_cache_hit" });
      if (emitCompleted) {
        await this.event_store.append(ctx.run_id, "completed", {
          turns_used: 0,
          refused: false,
        });
      }
      const events = await this.event_store.replaySince(ctx.run_id, 0);
      const elapsedMs = performance.now() - t0;
      const faqResp: QueryResponse = {
        run_id: ctx.run_id,
        answer: route.matched_faq.answer,
        citations: [...route.matched_faq.citations],
        refused: false,
        refusal_reason: null,
        route: "faq_cache_hit",
        turns_used: 0,
        cost_usd_exact: "0",
        evidence_count: route.matched_faq.citations.length,
        events,
        retrieval_ledger: {
          plan: { route: "faq_cache_hit", route_reason: route.reason },
        },
      };
      this.telemetry.recordSpan({
        traceId: ctx.run_id,
        runId: ctx.run_id,
        tenantId: ctx.tenant_id,
        operationName: "query.faq_short_circuit",
        spanKind: "SERVER",
        route: "faq_cache_hit",
        costUsd: Rational.ZERO,
        ttltMs: elapsedMs,
        completedTask: true,
        refused: false,
      });
      const safeQ = (await this.pii_gateway.redactForHumanUi(req.question)).redacted_text;
      this.flywheel.recordRunTrace({
        run_id: ctx.run_id,
        tenant_id: ctx.tenant_id,
        user_id: ctx.user_id,
        question: safeQ,
        route: "faq_cache_hit",
        refused: false,
        refusal_reason: null,
        turns_used: 0,
        cost_usd_exact: "0",
        ttlt_ms: Number(elapsedMs.toFixed(2)),
        citation_count: faqResp.citations.length,
        citation_verified: true,
        cited_tenant_ids: [ctx.tenant_id],
        retrieval_ledger: faqResp.retrieval_ledger,
        created_at: new Date().toISOString(),
      });
      return faqResp;
    }

    const resp = await runWithRequestContext(ctx, () =>
      this.harness.run(req, {
        emitCompleted,
        signal,
        drainSteers: () => this.active_runs.drainSteers(ctx.run_id),
        routeDecision: route,
        conversationHistory: history,
      }),
    );
    const elapsedMs = performance.now() - t0;
    const citFailed =
      resp.refusal_reason === "CITATION_VERIFICATION_FAILED" ||
      resp.refusal_reason === "NLI_ENTAILMENT_FAILED";
    this.telemetry.recordSpan({
      traceId: ctx.run_id,
      runId: ctx.run_id,
      tenantId: ctx.tenant_id,
      operationName: "query.harness",
      spanKind: "SERVER",
      modelId: this.llm.model_id,
      route: resp.route,
      costUsd: Rational.fromString(resp.cost_usd_exact),
      ttltMs: elapsedMs,
      completedTask: !resp.refused,
      refused: resp.refused,
      citationFailed: citFailed,
    });
    const safeQ = (await this.pii_gateway.redactForHumanUi(req.question)).redacted_text;
    this.flywheel.recordRunTrace({
      run_id: ctx.run_id,
      tenant_id: ctx.tenant_id,
      user_id: ctx.user_id,
      question: safeQ,
      route: resp.route,
      refused: resp.refused,
      refusal_reason: resp.refusal_reason,
      turns_used: resp.turns_used,
      cost_usd_exact: resp.cost_usd_exact,
      ttlt_ms: Number(elapsedMs.toFixed(2)),
      citation_count: resp.citations.length,
      citation_verified: !citFailed,
      cited_tenant_ids: resp.citations.length > 0 ? [ctx.tenant_id] : [],
      retrieval_ledger: resp.retrieval_ledger,
      created_at: new Date().toISOString(),
    });
    return resp;
  }

  public async retrieveEvidence(
    ctx: RequestContext,
    options: {
      query: string;
      topK?: number;
      category?: string | null;
      metadataFilter?: Record<string, unknown> | null;
      useRerank?: boolean;
      scoreThreshold?: number | null;
    },
  ): Promise<[RetrievedEvidence[], Record<string, unknown>]> {
    this.control_plane.assertServiceAvailable();
    const safeK = Math.max(1, Math.min(50, Math.trunc(options.topK ?? 6)));
    const explicitFilter =
      options.metadataFilter != null ? parseFilterGroup(options.metadataFilter) : null;
    const plan = await this.harness.queryPlanner.plan(options.query);
    const extractedFilter =
      plan.extracted_filter != null ? parseFilterGroup(plan.extracted_filter) : null;
    const effectiveFilter = mergeFilterGroups(explicitFilter, extractedFilter);
    const effectiveCategory = options.category ?? plan.extracted_category ?? null;

    const ledger = new RetrievalLedger();
    ledger.plan = { ...plan } as Record<string, unknown>;
    ledger.recordPromptDigest(options.query);
    const registry = new ChunkHandleRegistry();

    const retrievalQueries = buildRetrievalQueries(plan);
    const qVecs = await this.embedding.embed(retrievalQueries, { role: "query" });
    const perBranchK = Math.max(safeK * 3, 15);

    const branchResults = await Promise.all(
      retrievalQueries.map((sq, idx) =>
        this.vector_index.searchHybrid(ctx, sq, qVecs[idx] ?? null, {
          topK: perBranchK,
          category: effectiveCategory,
          metadataFilter: effectiveFilter,
        }),
      ),
    );
    const channels: Array<[number, RetrievedEvidence[]]> = [];
    for (let idx = 0; idx < branchResults.length; idx += 1) {
      let cands = branchResults[idx]!;
      if (effectiveFilter !== null) {
        cands = cands.filter((e) => evaluateFilterAst(e, effectiveFilter));
      }
      if (cands.length > 0) {
        cands = expandRetrievedContext(cands);
        ledger.recordCandidates(cands, { channel: `hybrid_sq${idx}` });
        channels.push([idx === 0 ? 1.0 : 0.8, cands]);
      }
    }

    const auxRetrievers = getAllAuxRetrievers(this.plugins);
    if (auxRetrievers.length > 0) {
      const primaryQ = retrievalQueries[0] ?? options.query;
      const auxSettled = await Promise.allSettled(
        auxRetrievers.map((r) =>
          r.retrieve(ctx, primaryQ, {
            topK: safeK,
            category: effectiveCategory,
            metadataFilter: effectiveFilter,
          }),
        ),
      );
      for (let i = 0; i < auxRetrievers.length; i += 1) {
        const res = auxSettled[i]!;
        if (res.status !== "fulfilled") continue;
        let filteredAux = [...res.value];
        if (effectiveCategory !== null) {
          filteredAux = filteredAux.filter(
            (e) => String(e.chunk.metadata["category"] ?? "") === effectiveCategory,
          );
        }
        if (effectiveFilter !== null) {
          filteredAux = filteredAux.filter((e) => evaluateFilterAst(e, effectiveFilter));
        }
        if (filteredAux.length > 0) {
          const r = auxRetrievers[i]!;
          const weight = Number((r as { channel_weight?: unknown }).channel_weight ?? 0.7);
          ledger.recordCandidates(filteredAux, { channel: `aux:${r.engine_name}` });
          channels.push([weight, filteredAux]);
        }
      }
    }

    if (channels.length === 0) {
      return [[], ledger.toJSON()];
    }

    let ranked: RetrievedEvidence[];
    if (options.useRerank ?? true) {
      ranked = await this.rerank_pipeline.execute(options.query, channels, { topK: safeK });
    } else {
      ranked = rrfFuse(channels, { rrfK: 60 }).slice(0, safeK);
    }

    if (options.scoreThreshold != null && options.scoreThreshold > 0) {
      ranked = ranked.filter(
        (e) => Number(e.chunk.metadata["pre_boost_score"] ?? e.score) >= options.scoreThreshold!,
      );
    }

    ledger.recordReranked(ranked, { registry });
    return [ranked, ledger.toJSON()];
  }

  public async shutdown(): Promise<void> {
    if (this.shutdownPromise) {
      return this.shutdownPromise;
    }
    this.shutdownPromise = (async () => {
      this.ready = false;
      const safeRun = async (fn: () => unknown): Promise<void> => {
        try {
          await fn();
        } catch {
          // Isolate per-resource shutdown errors so all remaining resources still close cleanly
        }
      };

      const closeable = async (obj: unknown): Promise<void> => {
        if (!obj || typeof obj !== "object") return;
        const rec = obj as { close?: () => unknown; aclose?: () => unknown };
        if (typeof rec.close === "function") {
          await safeRun(() => rec.close!());
        } else if (typeof rec.aclose === "function") {
          await safeRun(() => rec.aclose!());
        }
      };

      await safeRun(() => this.active_runs.abortAll());
      await safeRun(() => this.sessions.close());
      await safeRun(() => this.flywheel.close());
      await safeRun(() => this.memory_store.close());
      await safeRun(() => this.sql_track.close());
      if (this.doc_store instanceof SQLiteKnowledgeStore) {
        await safeRun(() => (this.doc_store as SQLiteKnowledgeStore).close());
      } else {
        await closeable(this.doc_store);
      }
      if (this.event_store !== (this.doc_store as unknown)) {
        await closeable(this.event_store);
      }
      for (const adapter of [this.llm, this.embedding, this.reranker]) {
        await closeable(adapter);
      }
      await closeable(this.plugins.ontology_client);
      await closeable(this.plugins.graph_or_tree_retriever);
      for (const fed of this.plugins.federated_retrievers) {
        await closeable(fed);
      }
    })();
    return this.shutdownPromise;
  }

  public async close(): Promise<void> {
    await this.shutdown();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.shutdown();
  }

  public buildHealthPayload(): Record<string, unknown> {
    const ks = this.control_plane.kill_switch_level;
    const killed = this.control_plane.kill_switch_active;
    const effectiveReady = this.ready && !killed;
    return {
      status: effectiveReady ? "ready" : killed ? "killed" : "draining",
      ready: effectiveReady,
      service: "MeowRAG",
      kill_switch: ks,
      kill_switch_active: killed,
      shedded_tools: [...this.control_plane.shedded_tools].sort(),
    };
  }
}
