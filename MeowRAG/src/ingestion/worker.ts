/**
 * Tenant-Isolated Fair Task Queue, Lease Fencing, Incremental CDC & DLQ Worker.
 */

import crypto from "node:crypto";

import { RequestContext } from "../domain/context.js";
import {
  EmbeddingDimensionMismatchError,
  MeowRAGError,
  TenantAccessDeniedError,
} from "../domain/errors.js";
import {
  ContentStatus,
  TaintLevel,
  computeSha256,
  createDocument,
  type Chunk,
  type Document,
} from "../domain/models.js";
import type {
  DocumentParserProtocol,
  DocumentStore,
  EmbeddingProvider,
  GraphOrTreeRetrieverProtocol,
  MediaAssetStore,
  VectorIndex,
} from "../domain/protocols.js";
import type { ChunkStrategyKind } from "../config.js";
import { detectPromptInjection, stripInvisibleControls } from "../security/injection.js";
import { chunkMarkdownDocument } from "./chunking.js";
import { validateFiniteVectors } from "./embedding-guard.js";
import type { ChunkEnricherProtocol } from "./enricher.js";
import { chunkParentChild, chunkSentenceWindow } from "./hierarchical-chunker.js";
import { CoherenceSegmentMerger, SemanticChunker } from "./semantic-chunker.js";

export interface IngestionJob {
  tenant_id: string;
  doc_id: string;
  title: string;
  filename: string;
  raw_bytes: Buffer;
  category: string;
  acl_roles: ReadonlySet<string>;
  taint_level: TaintLevel;
  caller_ctx: RequestContext | null;
  job_id: string;
  attempts: number;
  max_attempts: number;
  fencing_token: number;
  last_error: string | null;
  raw_blob_uri: string | null;
}

export function createIngestionJob(input: {
  tenant_id: string;
  doc_id: string;
  title: string;
  filename: string;
  raw_bytes: Buffer | Uint8Array;
  category?: string;
  acl_roles?: Iterable<string>;
  taint_level?: TaintLevel;
  caller_ctx?: RequestContext | null;
  job_id?: string;
  max_attempts?: number;
  raw_blob_uri?: string | null;
}): IngestionJob {
  return {
    tenant_id: input.tenant_id,
    doc_id: input.doc_id,
    title: input.title,
    filename: input.filename,
    raw_bytes: Buffer.from(input.raw_bytes),
    category: input.category ?? "general",
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    taint_level: input.taint_level ?? TaintLevel.TRUSTED,
    caller_ctx: input.caller_ctx ?? null,
    job_id: input.job_id ?? `job_${crypto.randomBytes(5).toString("hex")}`,
    attempts: 0,
    max_attempts: input.max_attempts ?? 3,
    fencing_token: 0,
    last_error: null,
    raw_blob_uri: input.raw_blob_uri ?? null,
  };
}

export class TenantIsolatedTaskQueue {
  private readonly tenantQueues = new Map<string, IngestionJob[]>();
  private readonly tenantRing: string[] = [];
  private readonly inflight = new Map<string, IngestionJob>();
  private readonly _dlq: IngestionJob[] = [];
  private readonly maxDlqSize: number;
  private fencingCounter = 0;

  public constructor(options: { maxDlqSize?: number } = {}) {
    this.maxDlqSize = Math.max(16, Math.trunc(options.maxDlqSize ?? 500));
  }

  public get dlq(): IngestionJob[] {
    return [...this._dlq];
  }

  public pendingCount(): number {
    let total = 0;
    for (const q of this.tenantQueues.values()) total += q.length;
    return total;
  }

  public enqueue(job: IngestionJob): string {
    let q = this.tenantQueues.get(job.tenant_id);
    if (!q) {
      q = [];
      this.tenantQueues.set(job.tenant_id, q);
      this.tenantRing.push(job.tenant_id);
    }
    q.push(job);
    return job.job_id;
  }

  public leaseNext(): IngestionJob | null {
    let checked = 0;
    const totalTenants = this.tenantRing.length;
    while (checked < totalTenants) {
      const tenantId = this.tenantRing.shift();
      if (!tenantId) break;
      const q = this.tenantQueues.get(tenantId);
      if (q && q.length > 0) {
        const job = q.shift()!;
        if (q.length > 0) {
          this.tenantRing.push(tenantId);
        } else {
          this.tenantQueues.delete(tenantId);
        }
        this.fencingCounter += 1;
        job.fencing_token = this.fencingCounter;
        job.attempts += 1;
        this.inflight.set(job.job_id, job);
        return job;
      }
      this.tenantQueues.delete(tenantId);
      checked += 1;
    }
    return null;
  }

  public leaseJob(jobId: string): IngestionJob | null {
    for (const tenantId of [...this.tenantRing]) {
      const q = this.tenantQueues.get(tenantId);
      if (!q) continue;
      const idx = q.findIndex((c) => c.job_id === jobId);
      if (idx >= 0) {
        const [candidate] = q.splice(idx, 1);
        if (!candidate) return null;
        if (q.length === 0) {
          this.tenantQueues.delete(tenantId);
          const ringIdx = this.tenantRing.indexOf(tenantId);
          if (ringIdx >= 0) this.tenantRing.splice(ringIdx, 1);
        }
        this.fencingCounter += 1;
        candidate.fencing_token = this.fencingCounter;
        candidate.attempts += 1;
        this.inflight.set(candidate.job_id, candidate);
        return candidate;
      }
    }
    return null;
  }

  public ack(jobId: string): void {
    this.inflight.delete(jobId);
  }

  public nack(jobId: string, error: string): "missing" | "dlq" | "requeued" {
    const job = this.inflight.get(jobId);
    if (!job) return "missing";
    this.inflight.delete(jobId);
    job.last_error = error;
    if (job.attempts >= job.max_attempts) {
      job.raw_bytes = Buffer.alloc(0);
      this._dlq.push(job);
      while (this._dlq.length > this.maxDlqSize) {
        this._dlq.shift();
      }
      return "dlq";
    }
    this.enqueue(job);
    return "requeued";
  }

  public popDlqJob(jobId: string): IngestionJob | null {
    const idx = this._dlq.findIndex((j) => j.job_id === jobId);
    if (idx < 0) return null;
    const [job] = this._dlq.splice(idx, 1);
    return job ?? null;
  }
}

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

export class IngestionWorker {
  private readonly queue: TenantIsolatedTaskQueue;
  public readonly parser: DocumentParserProtocol;
  private readonly embedding: EmbeddingProvider;
  private readonly docStore: DocumentStore;
  private readonly vectorIndex: VectorIndex;
  private readonly chunkStrategy: ChunkStrategyKind;
  private readonly chunkMaxTokens: number | null;
  private readonly chunkOverlapTokens: number;
  private readonly splitOnPageBoundary: boolean;
  private readonly enricher: ChunkEnricherProtocol | null;
  private readonly segmentMerger: CoherenceSegmentMerger | null;
  private readonly auxIndexers: GraphOrTreeRetrieverProtocol[];
  private readonly dlqBlobStore: MediaAssetStore | null;
  private readonly onDlqAlert: ((job: IngestionJob) => Promise<void> | void) | null;
  private readonly appliedFencing = new Map<string, number>();
  private readonly maxAppliedFencingEntries: number;
  private readonly maxCachedChunkEmbeddings: number;
  private readonly chunkEmbeddingCache = new Map<string, number[]>();

  public constructor(options: {
    queue: TenantIsolatedTaskQueue;
    parser: DocumentParserProtocol;
    embedding: EmbeddingProvider;
    docStore: DocumentStore;
    vectorIndex: VectorIndex;
    maxCachedChunkEmbeddings?: number;
    maxAppliedFencingEntries?: number;
    chunkStrategy?: ChunkStrategyKind;
    chunkMaxTokens?: number | null;
    chunkOverlapTokens?: number;
    splitOnPageBoundary?: boolean;
    enricher?: ChunkEnricherProtocol | null;
    segmentMerger?: CoherenceSegmentMerger | null;
    auxIndexers?: readonly GraphOrTreeRetrieverProtocol[] | null;
    dlqBlobStore?: MediaAssetStore | null;
    onDlqAlert?: ((job: IngestionJob) => Promise<void> | void) | null;
  }) {
    this.queue = options.queue;
    this.parser = options.parser;
    this.embedding = options.embedding;
    this.docStore = options.docStore;
    this.vectorIndex = options.vectorIndex;
    this.chunkStrategy = options.chunkStrategy ?? "recursive";
    this.chunkMaxTokens = options.chunkMaxTokens ?? null;
    this.chunkOverlapTokens = Math.max(0, Math.trunc(options.chunkOverlapTokens ?? 0));
    this.splitOnPageBoundary = options.splitOnPageBoundary ?? true;
    this.enricher = options.enricher ?? null;
    this.segmentMerger = options.segmentMerger ?? null;
    this.auxIndexers = [...(options.auxIndexers ?? [])];
    this.dlqBlobStore = options.dlqBlobStore ?? null;
    this.onDlqAlert = options.onDlqAlert ?? null;
    this.maxCachedChunkEmbeddings = Math.max(128, options.maxCachedChunkEmbeddings ?? 50_000);
    this.maxAppliedFencingEntries = Math.max(128, options.maxAppliedFencingEntries ?? 10_000);
  }

  private async buildChunks(doc: Document): Promise<Chunk[]> {
    let chunks: Chunk[];
    if (this.chunkStrategy === "parent_child") {
      const parentToks = Math.max(256, this.chunkMaxTokens ?? 768);
      const childToks = Math.max(64, Math.min(160, Math.floor(parentToks / 3)));
      chunks = chunkParentChild(doc, {
        parentMaxTokens: parentToks,
        childMaxTokens: childToks,
        childOverlapTokens: this.chunkOverlapTokens || 24,
        splitOnPageBoundary: this.splitOnPageBoundary,
      });
    } else if (this.chunkStrategy === "sentence_window") {
      chunks = chunkSentenceWindow(doc, { windowSentences: 2 });
    } else if (this.chunkStrategy === "semantic") {
      const sem = new SemanticChunker(this.embedding, {
        maxTokens: this.chunkMaxTokens ?? 512,
      });
      chunks = await sem.chunkDocument(doc);
    } else {
      chunks = chunkMarkdownDocument(doc, {
        maxTokens: this.chunkMaxTokens,
        overlapTokens: this.chunkOverlapTokens,
        splitOnPageBoundary: this.splitOnPageBoundary,
      });
    }

    if (this.segmentMerger && chunks.length > 0) {
      chunks = await this.segmentMerger.mergeChunks(chunks);
    }
    if (this.enricher && chunks.length > 0) {
      chunks = await this.enricher.enrich(doc, chunks);
    }
    return chunks;
  }

  private cacheGetVector(cacheKey: string): number[] | null {
    const vec = this.chunkEmbeddingCache.get(cacheKey);
    if (!vec || vec.length !== this.embedding.dimension) return null;
    this.chunkEmbeddingCache.delete(cacheKey);
    this.chunkEmbeddingCache.set(cacheKey, vec);
    return [...vec];
  }

  private cachePutVector(cacheKey: string, vec: readonly number[]): void {
    this.chunkEmbeddingCache.delete(cacheKey);
    this.chunkEmbeddingCache.set(cacheKey, [...vec]);
    while (this.chunkEmbeddingCache.size > this.maxCachedChunkEmbeddings) {
      const oldest = this.chunkEmbeddingCache.keys().next();
      if (!oldest.done) this.chunkEmbeddingCache.delete(oldest.value);
    }
  }

  public async processOne(): Promise<Record<string, unknown> | null> {
    const job = this.queue.leaseNext();
    if (!job) return null;
    return await this.processLeasedJob(job);
  }

  public async processJob(
    jobId: string,
    options: { discardOnFailure?: boolean } = {},
  ): Promise<Record<string, unknown> | null> {
    const job = this.queue.leaseJob(jobId);
    if (!job) return null;
    return await this.processLeasedJob(job, options);
  }

  private async processLeasedJob(
    job: IngestionJob,
    options: { discardOnFailure?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const docKey = `${job.tenant_id}\0${job.doc_id}`;
    try {
      const [rawText, rawParseMeta] = await this.parser.parseBytes(job.raw_bytes, {
        filename: job.filename,
        stripMetadata: true,
      });
      const text = stripInvisibleControls(rawText);
      if (!text.trim()) {
        throw new Error(`Parsed document '${job.doc_id}' produced empty text.`);
      }

      const parseMeta: Record<string, unknown> = {
        ...rawParseMeta,
        invisible_controls_stripped: text !== rawText,
      };
      let effectiveTaint = job.taint_level;
      const injHit = detectPromptInjection(text);
      if (injHit !== null) {
        effectiveTaint = TaintLevel.UNTRUSTED;
        parseMeta["indirect_injection_detected"] = true;
        parseMeta["injection_match"] = injHit.slice(0, 64);
      } else {
        parseMeta["indirect_injection_detected"] = false;
      }

      const contentHash = computeSha256(text);
      const inspectCtx =
        job.caller_ctx ??
        new RequestContext({
          tenant_id: job.tenant_id,
          user_id: "system_ingestion_worker",
          acl_roles: new Set([...job.acl_roles, "public"]),
        });

      const existing = await this.docStore.getDocument(inspectCtx, job.doc_id);
      if (
        existing &&
        existing.content_hash === contentHash &&
        existing.title === job.title &&
        existing.category === job.category &&
        setsEqual(existing.acl_roles, job.acl_roles) &&
        existing.taint_level === effectiveTaint
      ) {
        this.queue.ack(job.job_id);
        return {
          job_id: job.job_id,
          doc_id: job.doc_id,
          action: "skipped_unchanged",
          taint_level: effectiveTaint,
          chunks: 0,
        };
      }

      if (job.fencing_token < (this.appliedFencing.get(docKey) ?? 0)) {
        this.queue.ack(job.job_id);
        return {
          job_id: job.job_id,
          doc_id: job.doc_id,
          action: "dropped_stale_fence",
          chunks: 0,
        };
      }

      const status = (parseMeta["status"] as ContentStatus | undefined) ?? ContentStatus.READY;
      const nextVersion = existing ? existing.version + 1 : 1;
      const doc = createDocument({
        doc_id: job.doc_id,
        tenant_id: job.tenant_id,
        title: job.title,
        category: job.category,
        content: text,
        acl_roles: job.acl_roles,
        version: nextVersion,
        content_hash: contentHash,
        status,
        taint_level: effectiveTaint,
        metadata: { parse_meta: parseMeta },
      });

      // B4: Pre-warm persistent chunk embeddings from docStore so restarts still skip unchanged chunks!
      if (existing) {
        const storeWithChunks = this.docStore as unknown as {
          getDocumentChunks?: (ctx: RequestContext, docId: string) => Promise<Chunk[]>;
        };
        if (typeof storeWithChunks.getDocumentChunks === "function") {
          const priorChunks = await storeWithChunks.getDocumentChunks(inspectCtx, job.doc_id);
          for (const oldCh of priorChunks) {
            if (oldCh.embedding && oldCh.embedding.length === this.embedding.dimension) {
              const oldText = oldCh.index_text || oldCh.content;
              if (oldText) {
                const oldKey = `${job.tenant_id}\0${this.embedding.model_id}\0${computeSha256(oldText)}`;
                this.cachePutVector(oldKey, oldCh.embedding);
              }
            }
          }
        }
      }

      const chunks = await this.buildChunks(doc);
      const vectorsByIdx: Array<number[] | null> = new Array<number[] | null>(chunks.length).fill(
        null,
      );
      const missingIndices: number[] = [];
      const missingTexts: string[] = [];
      const missingKeys: string[] = [];
      const pendingKeyToPos = new Map<string, number>();
      let reusedCount = 0;

      for (let idx = 0; idx < chunks.length; idx += 1) {
        const chunk = chunks[idx]!;
        const embedText = chunk.index_text || chunk.content;
        const cKey = `${job.tenant_id}\0${this.embedding.model_id}\0${computeSha256(embedText)}`;
        const cached = this.cacheGetVector(cKey);
        if (cached !== null) {
          vectorsByIdx[idx] = cached;
          reusedCount += 1;
          continue;
        }
        if (!pendingKeyToPos.has(cKey)) {
          pendingKeyToPos.set(cKey, missingTexts.length);
          missingTexts.push(embedText);
          missingKeys.push(cKey);
        }
        missingIndices.push(idx);
      }

      const newlyEmbeddedCount = missingTexts.length;
      if (missingTexts.length > 0) {
        const freshVectors = await this.embedding.embed(missingTexts, { role: "document" });
        if (freshVectors.length !== missingTexts.length) {
          throw new EmbeddingDimensionMismatchError(
            `Embedding provider '${this.embedding.model_id}' returned ${freshVectors.length} vectors for ${missingTexts.length} texts.`,
          );
        }
        await validateFiniteVectors(freshVectors, { expectedDim: this.embedding.dimension });
        for (let i = 0; i < missingKeys.length; i += 1) {
          this.cachePutVector(missingKeys[i]!, freshVectors[i]!);
        }
        for (const idx of missingIndices) {
          const chunk = chunks[idx]!;
          const embedText = chunk.index_text || chunk.content;
          const cKey = `${job.tenant_id}\0${this.embedding.model_id}\0${computeSha256(embedText)}`;
          const pos = pendingKeyToPos.get(cKey)!;
          vectorsByIdx[idx] = [...freshVectors[pos]!];
        }
      }

      const embeddedChunks: Chunk[] = chunks.map((c, idx) => ({
        ...c,
        embedding: vectorsByIdx[idx] ?? null,
      }));

      await this.docStore.upsertDocument(doc, embeddedChunks, { callerCtx: job.caller_ctx });
      if ((this.vectorIndex as unknown) !== (this.docStore as unknown)) {
        await this.vectorIndex.upsertChunks(embeddedChunks, { callerCtx: job.caller_ctx });
      }
      for (const aux of this.auxIndexers) {
        try {
          await aux.indexDocument(inspectCtx, doc, embeddedChunks);
        } catch {
          // Aux indexer failure never blocks authoritative ingestion
        }
      }
      this.appliedFencing.delete(docKey);
      this.appliedFencing.set(docKey, job.fencing_token);
      while (this.appliedFencing.size > this.maxAppliedFencingEntries) {
        const oldest = this.appliedFencing.keys().next();
        if (oldest.done) break;
        this.appliedFencing.delete(oldest.value);
      }
      this.queue.ack(job.job_id);

      return {
        job_id: job.job_id,
        doc_id: job.doc_id,
        action: "indexed",
        version: nextVersion,
        status,
        taint_level: effectiveTaint,
        chunks: embeddedChunks.length,
        reused_chunk_embeddings: reusedCount,
        embedded_chunks: newlyEmbeddedCount,
      };
    } catch (err) {
      if (err instanceof TenantAccessDeniedError) {
        this.queue.ack(job.job_id);
        throw err;
      }
      const name = err instanceof Error ? err.constructor.name : typeof err;
      const msg = err instanceof Error ? err.message : String(err);
      const safeError = err instanceof MeowRAGError ? err.safePublicMessage : "Ingestion failed.";
      if (options.discardOnFailure) {
        this.queue.ack(job.job_id);
        return {
          job_id: job.job_id,
          doc_id: job.doc_id,
          action: "failed",
          error: safeError,
        };
      }
      if (job.attempts >= job.max_attempts && this.dlqBlobStore && job.raw_bytes.length > 0) {
        try {
          const [uri] = await this.dlqBlobStore.putAsset(
            job.tenant_id,
            `dlq_${job.job_id}`,
            job.raw_bytes,
            {
              mimeType: "application/octet-stream",
              metadata: { doc_id: job.doc_id, filename: job.filename },
            },
          );
          job.raw_blob_uri = uri;
        } catch {
          // Best-effort spill; still move job to DLQ
        }
      }
      const outcome = this.queue.nack(job.job_id, `${name}: ${msg}`);
      if (outcome === "dlq" && this.onDlqAlert) {
        try {
          await this.onDlqAlert(job);
        } catch {
          // Alert hook failure must not crash ingestion worker
        }
      }
      return {
        job_id: job.job_id,
        doc_id: job.doc_id,
        action: outcome,
        error: safeError,
        raw_blob_uri: job.raw_blob_uri,
      };
    }
  }

  public listDlq(tenantId?: string | null): Array<Record<string, unknown>> {
    const items = tenantId
      ? this.queue.dlq.filter((job) => job.tenant_id === tenantId)
      : this.queue.dlq;
    return items.map((job) => ({
      job_id: job.job_id,
      tenant_id: job.tenant_id,
      doc_id: job.doc_id,
      title: job.title,
      filename: job.filename,
      attempts: job.attempts,
      max_attempts: job.max_attempts,
      last_error: job.last_error
        ? job.last_error.split(/\r?\n/)[0]!.slice(0, 200)
        : null,
      raw_blob_uri: job.raw_blob_uri,
    }));
  }

  public async replayDlqJob(
    ctxOrJobId: RequestContext | string,
    maybeJobId?: string,
  ): Promise<Record<string, unknown> | null> {
    const ctx = typeof ctxOrJobId === "string" ? null : ctxOrJobId;
    const jobId = typeof ctxOrJobId === "string" ? ctxOrJobId : (maybeJobId ?? "");
    if (!jobId) return null;

    if (ctx) {
      const target = this.queue.dlq.find((j) => j.job_id === jobId);
      if (!target || target.tenant_id !== ctx.tenant_id) {
        return null;
      }
    }

    const job = this.queue.popDlqJob(jobId);
    if (!job) return null;
    if (ctx && job.tenant_id !== ctx.tenant_id) {
      // Defensive restore if concurrent mutation occurred
      this.queue.dlq.push(job);
      return null;
    }
    if (job.raw_bytes.length === 0 && job.raw_blob_uri && this.dlqBlobStore) {
      const restored = await this.dlqBlobStore.getAsset(job.tenant_id, `dlq_${job.job_id}`);
      if (restored) {
        job.raw_bytes = restored[0];
      }
    }
    job.attempts = 0;
    job.last_error = null;
    this.queue.enqueue(job);
    return await this.processJob(job.job_id);
  }
}
