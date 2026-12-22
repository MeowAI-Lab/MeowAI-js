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
} from "../domain/models.js";
import type {
  DocumentParserProtocol,
  DocumentStore,
  EmbeddingProvider,
  VectorIndex,
} from "../domain/protocols.js";
import { chunkMarkdownDocument } from "./chunking.js";
import { validateFiniteVectors } from "./embedding-guard.js";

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
      this._dlq.push(job);
      while (this._dlq.length > this.maxDlqSize) {
        this._dlq.shift();
      }
      return "dlq";
    }
    this.enqueue(job);
    return "requeued";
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
  private readonly parser: DocumentParserProtocol;
  private readonly embedding: EmbeddingProvider;
  private readonly docStore: DocumentStore;
  private readonly vectorIndex: VectorIndex;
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
  }) {
    this.queue = options.queue;
    this.parser = options.parser;
    this.embedding = options.embedding;
    this.docStore = options.docStore;
    this.vectorIndex = options.vectorIndex;
    this.maxCachedChunkEmbeddings = Math.max(128, options.maxCachedChunkEmbeddings ?? 50_000);
    this.maxAppliedFencingEntries = Math.max(128, options.maxAppliedFencingEntries ?? 10_000);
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
      const [text, parseMeta] = await this.parser.parseBytes(job.raw_bytes, {
        filename: job.filename,
        stripMetadata: true,
      });
      if (!text.trim()) {
        throw new Error(`Parsed document '${job.doc_id}' produced empty text.`);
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
        setsEqual(existing.acl_roles, job.acl_roles)
      ) {
        this.queue.ack(job.job_id);
        return {
          job_id: job.job_id,
          doc_id: job.doc_id,
          action: "skipped_unchanged",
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
        taint_level: job.taint_level,
        metadata: { parse_meta: parseMeta },
      });

      const chunks = chunkMarkdownDocument(doc);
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
      const outcome = this.queue.nack(job.job_id, `${name}: ${msg}`);
      return {
        job_id: job.job_id,
        doc_id: job.doc_id,
        action: outcome,
        error: safeError,
      };
    }
  }
}
