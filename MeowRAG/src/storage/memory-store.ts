/**
 * Zero-Docker in-memory storage, index-level pre-filtered hybrid search, spill & event stores.
 */

import { performance } from "node:perf_hooks";

import { splitLines, truncateUtf8Safe } from "@meowai/core";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import {
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type GrepMatch,
  type OutlineItem,
  type RetrievedEvidence,
  type RunEvent,
} from "../domain/models.js";
import type {
  BlobSpillStore,
  DocumentStore,
  EventStore,
  VectorIndex,
} from "../domain/protocols.js";
import { OkapiBM25Index } from "../retrieval/bm25.js";
import { validateSafeRegex } from "../retrieval/explorer.js";
import { evaluateFilterAst, type FilterGroup } from "../retrieval/query-intelligence.js";

export { splitLines };

export function utf8TruncateLines(
  lines: readonly string[],
  options: { startLineNo: number; maxBytes: number },
): [string, number | null] {
  const out: string[] = [];
  let usedBytes = 0;
  for (let offset = 0; offset < lines.length; offset += 1) {
    const lineNo = options.startLineNo + offset;
    const formatted = `${lineNo}: ${lines[offset]}`;
    const encodedLen = Buffer.byteLength(`${formatted}\n`, "utf8");
    if (out.length > 0 && usedBytes + encodedLen > options.maxBytes) {
      return [out.join("\n"), lineNo];
    }
    if (out.length === 0 && encodedLen > options.maxBytes) {
      const [truncated] = truncateUtf8Safe(formatted, options.maxBytes);
      out.push(truncated);
      return [out.join("\n"), offset + 1 < lines.length ? lineNo + 1 : null];
    }
    out.push(formatted);
    usedBytes += encodedLen;
  }
  return [out.join("\n"), null];
}

export function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length) return 0.0;
  let dot = 0.0;
  let naSq = 0.0;
  let nbSq = 0.0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    naSq += x * x;
    nbSq += y * y;
  }
  const na = Math.sqrt(naSq);
  const nb = Math.sqrt(nbSq);
  if (na === 0.0 || nb === 0.0) return 0.0;
  return dot / (na * nb);
}

export class InMemoryKnowledgeStore implements DocumentStore, VectorIndex {
  private readonly rrfK: number;
  private readonly recencyHalfLifeDays: number;
  private readonly docs = new Map<string, Document>();
  private readonly chunks = new Map<string, Chunk[]>();
  private readonly bm25 = new OkapiBM25Index();
  private readonly metaKv = new Map<string, string>();

  public constructor(options: { rrfK?: number; recencyHalfLifeDays?: number } = {}) {
    this.rrfK = options.rrfK ?? 60;
    this.recencyHalfLifeDays = options.recencyHalfLifeDays ?? 365.0;
  }

  private static docKey(tenantId: string, docId: string): string {
    return `${tenantId}\0${docId}`;
  }

  public async upsertDocument(
    doc: Document,
    chunks: readonly Chunk[],
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<void> {
    const callerCtx = options.callerCtx ?? null;
    if (callerCtx && callerCtx.tenant_id !== doc.tenant_id) {
      throw new TenantAccessDeniedError("Cannot write document across tenant boundary.");
    }
    const key = InMemoryKnowledgeStore.docKey(doc.tenant_id, doc.doc_id);
    if (callerCtx && !callerCtx.acl_roles.has("admin")) {
      const existing = this.docs.get(key);
      if (existing && !callerCtx.canAccessRoles(existing.acl_roles)) {
        throw new TenantAccessDeniedError(
          `Caller lacks ACL permission to overwrite existing document '${doc.doc_id}'.`,
        );
      }
    }
    for (const ch of chunks) {
      if (ch.tenant_id !== doc.tenant_id || ch.doc_id !== doc.doc_id) {
        throw new Error("Chunk tenant_id/doc_id must match parent Document.");
      }
      if (ch.embedding !== null && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
    }
    this.docs.set(key, doc);
    this.chunks.set(key, [...chunks]);
    this.bm25.removeDocument(doc.tenant_id, doc.doc_id);
    const enriched = chunks.map((ch) =>
      ch.metadata["category"] === undefined
        ? { ...ch, metadata: { ...ch.metadata, category: doc.category } }
        : ch,
    );
    this.bm25.upsertChunks(enriched);
  }

  public async upsertChunks(
    chunks: readonly Chunk[],
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<void> {
    const callerCtx = options.callerCtx ?? null;
    const grouped = new Map<string, Chunk[]>();
    for (const ch of chunks) {
      if (callerCtx && callerCtx.tenant_id !== ch.tenant_id) {
        throw new TenantAccessDeniedError("Cannot write chunks across tenant boundary.");
      }
      if (ch.embedding !== null && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
      const key = InMemoryKnowledgeStore.docKey(ch.tenant_id, ch.doc_id);
      // Enforce chunk_id ownership & existing chunk ACL across all docs in the tenant.
      const tenantPrefix = `${ch.tenant_id}\0`;
      for (const [existingKey, existingList] of this.chunks.entries()) {
        if (!existingKey.startsWith(tenantPrefix)) continue;
        const match = existingList.find((c) => c.chunk_id === ch.chunk_id);
        if (match) {
          if (match.doc_id !== ch.doc_id) {
            throw new TenantAccessDeniedError(
              `Chunk '${ch.chunk_id}' belongs to document '${match.doc_id}', not '${ch.doc_id}'.`,
            );
          }
          if (
            callerCtx &&
            !callerCtx.acl_roles.has("admin") &&
            !callerCtx.canAccessRoles(match.acl_roles)
          ) {
            throw new TenantAccessDeniedError(
              `Caller lacks ACL permission to update chunk '${ch.chunk_id}'.`,
            );
          }
        }
      }
      if (callerCtx && !callerCtx.acl_roles.has("admin")) {
        const existingDoc = this.docs.get(key);
        if (existingDoc && !callerCtx.canAccessRoles(existingDoc.acl_roles)) {
          throw new TenantAccessDeniedError(
            `Caller lacks ACL permission to update chunks for document '${ch.doc_id}'.`,
          );
        }
      }
      const list = grouped.get(key) ?? [];
      list.push(ch);
      grouped.set(key, list);
    }
    for (const [key, items] of grouped.entries()) {
      const existing = this.chunks.get(key) ?? [];
      const merged = new Map<string, Chunk>();
      for (const old of existing) {
        merged.set(old.chunk_id, old);
      }
      for (const incoming of items) {
        merged.set(incoming.chunk_id, incoming);
      }
      this.chunks.set(key, [...merged.values()]);
      const doc = this.docs.get(key);
      const enriched = items.map((ch) =>
        doc && ch.metadata["category"] === undefined
          ? { ...ch, metadata: { ...ch.metadata, category: doc.category } }
          : ch,
      );
      this.bm25.upsertChunks(enriched);
    }
  }

  public async deleteDocument(ctx: RequestContext, docId: string): Promise<boolean> {
    const key = InMemoryKnowledgeStore.docKey(ctx.tenant_id, docId);
    const doc = this.docs.get(key);
    if (!doc || !ctx.canAccessRoles(doc.acl_roles)) return false;
    this.docs.delete(key);
    this.chunks.delete(key);
    this.bm25.removeDocument(ctx.tenant_id, docId);
    return true;
  }

  public async deleteDocumentChunks(ctx: RequestContext, docId: string): Promise<number> {
    const key = InMemoryKnowledgeStore.docKey(ctx.tenant_id, docId);
    const doc = this.docs.get(key);
    if (!doc || !ctx.canAccessRoles(doc.acl_roles)) return 0;
    const removed = this.chunks.get(key) ?? [];
    this.chunks.delete(key);
    this.bm25.removeDocument(ctx.tenant_id, docId);
    return removed.length;
  }

  public async getDocument(ctx: RequestContext, docId: string): Promise<Document | null> {
    const doc = this.docs.get(InMemoryKnowledgeStore.docKey(ctx.tenant_id, docId));
    if (!doc || !ctx.canAccessRoles(doc.acl_roles)) return null;
    return doc;
  }

  public async getDocumentChunks(ctx: RequestContext, docId: string): Promise<Chunk[]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return [];
    return [...(this.chunks.get(InMemoryKnowledgeStore.docKey(ctx.tenant_id, docId)) ?? [])];
  }

  public async getMetaKv(key: string): Promise<string | null> {
    return this.metaKv.get(key) ?? null;
  }

  public async setMetaKv(key: string, value: string): Promise<void> {
    this.metaKv.set(key, value);
  }

  public async listDocuments(
    ctx: RequestContext,
    options: { category?: string | null; prefix?: string | null } = {},
  ): Promise<Document[]> {
    const results: Document[] = [];
    for (const doc of this.docs.values()) {
      if (doc.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(doc.acl_roles)) continue;
      if (options.category != null && doc.category !== options.category) continue;
      if (
        options.prefix != null &&
        !doc.doc_id.startsWith(options.prefix) &&
        !doc.title.startsWith(options.prefix)
      ) {
        continue;
      }
      results.push(doc);
    }
    results.sort((a, b) => (a.doc_id < b.doc_id ? -1 : a.doc_id > b.doc_id ? 1 : 0));
    return results;
  }

  public async getOutline(ctx: RequestContext, docId: string): Promise<OutlineItem[]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return [];
    const lines = splitLines(doc.content);
    const rawHeadings: Array<[number, string, number]> = [];
    let inFence = false;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      if (line.trim().startsWith("```")) {
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;
      const m = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
      if (m) {
        rawHeadings.push([m[1]!.length, m[2]!, i + 1]);
      }
    }
    return rawHeadings.map(([level, heading, startLine], i) => {
      const next = rawHeadings[i + 1];
      const endLine = next ? next[2] - 1 : Math.max(startLine, lines.length);
      return { level, heading, start_line: startLine, end_line: endLine };
    });
  }

  public async readSection(
    ctx: RequestContext,
    docId: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number } = {},
  ): Promise<[string, string | null]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return ["", null];
    const lines = splitLines(doc.content);
    const safeStart = Math.max(1, options.startLine ?? 1);
    const safeEnd =
      options.endLine != null ? Math.min(lines.length, options.endLine) : lines.length;
    if (safeStart > lines.length || safeStart > safeEnd) return ["", null];
    const slice = lines.slice(safeStart - 1, safeEnd);
    const [formatted, nextLine] = utf8TruncateLines(slice, {
      startLineNo: safeStart,
      maxBytes: options.maxBytes ?? 30720,
    });
    return [formatted, nextLine !== null ? `${docId}:${nextLine}` : null];
  }

  public async grepDocuments(
    ctx: RequestContext,
    pattern: string,
    options: { docIds?: readonly string[] | null; limit?: number } = {},
  ): Promise<GrepMatch[]> {
    validateSafeRegex(pattern);
    const compiled = new RegExp(pattern, "i");
    const limit = options.limit ?? 20;
    const matches: GrepMatch[] = [];
    let scannedBytes = 0;
    const maxScanBytes = 1_048_576;

    const docs = await this.listDocuments(ctx);
    const docFilter = options.docIds ? new Set(options.docIds) : null;

    for (const doc of docs) {
      if (docFilter !== null && !docFilter.has(doc.doc_id)) continue;
      const lines = splitLines(doc.content);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]!;
        scannedBytes += Buffer.byteLength(line, "utf8");
        if (scannedBytes > maxScanBytes) return matches;
        if (compiled.test(line)) {
          matches.push({
            doc_id: doc.doc_id,
            title: doc.title,
            line_no: i + 1,
            line_text: line.trim(),
          });
          if (matches.length >= limit) return matches;
        }
      }
    }
    return matches;
  }

  public async searchHybrid(
    ctx: RequestContext,
    query: string,
    queryEmbedding: readonly number[] | null,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 10;
    const activeFilter =
      options.metadataFilter &&
      typeof options.metadataFilter === "object" &&
      "predicates" in options.metadataFilter
        ? (options.metadataFilter as FilterGroup)
        : null;

    const authorizedChunks: Chunk[] = [];
    for (const [key, chunkList] of this.chunks.entries()) {
      const doc = this.docs.get(key);
      if (!doc || doc.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(doc.acl_roles)) continue;
      if (options.category != null && doc.category !== options.category) continue;
      for (const ch of chunkList) {
        if (!ctx.canAccessRoles(ch.acl_roles)) continue;
        const enrichedChunk =
          ch.metadata["category"] === undefined
            ? { ...ch, metadata: { ...ch.metadata, category: doc.category } }
            : ch;
        if (
          activeFilter !== null &&
          !evaluateFilterAst(
            createRetrievedEvidence({ chunk: enrichedChunk, score: 0, source_engine: "prefilter" }),
            activeFilter,
          )
        ) {
          continue;
        }
        authorizedChunks.push(enrichedChunk);
      }
    }

    if (authorizedChunks.length === 0) return [];

    const allowedChunkIds = new Set(authorizedChunks.map((c) => c.chunk_id));
    const bm25Hits = this.bm25.search(ctx, query, {
      topK: Math.max(topK * 3, 20),
      category: options.category ?? null,
      metadataFilter: activeFilter,
      allowedChunkIds,
    });
    const lexicalScores: Array<[Chunk, number]> = bm25Hits.map((ev) => [ev.chunk, ev.score]);

    const denseScores: Array<[Chunk, number]> = [];
    if (queryEmbedding !== null) {
      for (const ch of authorizedChunks) {
        if (ch.embedding !== null) {
          const sim = cosineSimilarity(queryEmbedding, ch.embedding);
          if (sim > 0) denseScores.push([ch, sim]);
        }
      }
      denseScores.sort((a, b) => b[1] - a[1]);
    }

    const rrfScores = new Map<string, number>();
    const chunkById = new Map<string, Chunk>();
    const rawLexById = new Map<string, number>();
    const rawDenseById = new Map<string, number>();
    const candCap = Math.max(topK * 3, 20);
    lexicalScores.slice(0, candCap).forEach(([ch, score], idx) => {
      rrfScores.set(ch.chunk_id, (rrfScores.get(ch.chunk_id) ?? 0) + 1.0 / (this.rrfK + idx + 1));
      chunkById.set(ch.chunk_id, ch);
      rawLexById.set(ch.chunk_id, score);
    });
    denseScores.slice(0, candCap).forEach(([ch, sim], idx) => {
      rrfScores.set(ch.chunk_id, (rrfScores.get(ch.chunk_id) ?? 0) + 1.0 / (this.rrfK + idx + 1));
      chunkById.set(ch.chunk_id, ch);
      rawDenseById.set(ch.chunk_id, sim);
    });

    if (rrfScores.size === 0) return [];

    const nowMs = Date.now();
    let maxRrf = 0;
    for (const v of rrfScores.values()) {
      if (v > maxRrf) maxRrf = v;
    }
    if (maxRrf === 0) maxRrf = 1.0;

    const fused: RetrievedEvidence[] = [];
    for (const [cid, rawRrf] of rrfScores.entries()) {
      const ch = chunkById.get(cid)!;
      const ageDays = Math.max(0.0, (nowMs - ch.updated_at.getTime()) / 86_400_000);
      const recencyFactor =
        0.85 + 0.15 * Math.exp((-Math.LN2 * ageDays) / this.recencyHalfLifeDays);
      const normalizedScore = (rawRrf / maxRrf) * recencyFactor;
      const enrichedMeta: Record<string, unknown> = { ...ch.metadata };
      const rawDense = rawDenseById.get(cid);
      if (rawDense !== undefined) {
        enrichedMeta["raw_dense_cosine"] = Number(rawDense.toFixed(6));
      }
      const rawLex = rawLexById.get(cid);
      if (rawLex !== undefined) {
        enrichedMeta["raw_lexical_score"] = Number(rawLex.toFixed(6));
      }
      fused.push(
        createRetrievedEvidence({
          chunk: { ...ch, metadata: enrichedMeta },
          score: Math.round(normalizedScore * 1_000_000) / 1_000_000,
          source_engine: "hybrid_rrf",
        }),
      );
    }

    fused.sort((a, b) => b.score - a.score);
    return fused.slice(0, topK);
  }
}

export class InMemoryBlobSpillStore implements BlobSpillStore {
  private readonly items = new Map<string, { content: string; expiresAt: number }>();
  private readonly maxEntries: number;

  public constructor(options: { maxEntries?: number } = {}) {
    this.maxEntries = Math.max(16, Math.trunc(options.maxEntries ?? 1000));
  }

  public async putSpill(
    key: string,
    content: string,
    options: { ttlSeconds?: number } = {},
  ): Promise<string> {
    const uri = `spill://memory/${key}`;
    const now = performance.now();
    const ttlMs = (options.ttlSeconds ?? 604800) * 1000;
    this.items.delete(uri);
    if (this.items.size >= this.maxEntries) {
      for (const [k, entry] of this.items.entries()) {
        if (now > entry.expiresAt) {
          this.items.delete(k);
        }
      }
      while (this.items.size >= this.maxEntries) {
        const oldest = this.items.keys().next();
        if (oldest.done) break;
        this.items.delete(oldest.value);
      }
    }
    this.items.set(uri, { content, expiresAt: now + ttlMs });
    return uri;
  }

  public async getSpill(spillUri: string): Promise<string | null> {
    const entry = this.items.get(spillUri);
    if (!entry) return null;
    if (performance.now() > entry.expiresAt) {
      this.items.delete(spillUri);
      return null;
    }
    return entry.content;
  }
}

export class InMemoryEventStore implements EventStore {
  private readonly events = new Map<string, RunEvent[]>();
  private readonly maxRuns: number;
  private readonly maxEventsPerRun: number;

  public constructor(options: { maxRuns?: number; maxEventsPerRun?: number } = {}) {
    this.maxRuns = Math.max(16, Math.trunc(options.maxRuns ?? 2000));
    this.maxEventsPerRun = Math.max(16, Math.trunc(options.maxEventsPerRun ?? 1000));
  }

  public async append(
    runId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<RunEvent> {
    let list = this.events.get(runId);
    if (!list) {
      while (this.events.size >= this.maxRuns) {
        const oldest = this.events.keys().next();
        if (oldest.done) break;
        this.events.delete(oldest.value);
      }
      list = [];
      this.events.set(runId, list);
    }
    const nextSeq = list.length > 0 ? list[list.length - 1]!.seq + 1 : 1;
    const ev: RunEvent = {
      seq: nextSeq,
      run_id: runId,
      event_type: eventType,
      payload,
      timestamp: new Date(),
    };
    list.push(ev);
    if (list.length > this.maxEventsPerRun) {
      list.splice(0, list.length - this.maxEventsPerRun);
    }
    return ev;
  }

  public async replaySince(runId: string, lastSeq = 0): Promise<RunEvent[]> {
    return (this.events.get(runId) ?? []).filter((e) => e.seq > lastSeq);
  }
}
