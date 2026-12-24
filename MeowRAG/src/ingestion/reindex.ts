/**
 * Blue-Green Corpus Re-indexing Utility (Stage 3: Phase 3D).
 *
 * Safely migrates a corpus from an old embedding space to a new embedding model
 * into a fresh target store/index without mutating the live source index:
 * 1. Validates the target embedding provider (`ping` + generative-model guard).
 * 2. Streams documents per tenant from `sourceDocStore`.
 * 3. Re-chunks under the requested strategy and embeds with `newEmbedding`.
 * 4. Writes into `targetDocStore` (and `targetVectorIndex` if distinct).
 * 5. Captures and persists the new `VectorSpaceFingerprint` into `targetDocStore`.
 */

import type { ChunkStrategyKind } from "../config.js";
import { RequestContext } from "../domain/context.js";
import type { Chunk, Document } from "../domain/models.js";
import type {
  DocumentStore,
  EmbeddingProvider,
  VectorIndex,
} from "../domain/protocols.js";
import { chunkMarkdownDocument } from "./chunking.js";
import {
  VectorSpaceProvenanceGate,
  serializeVectorSpaceFingerprint,
  validateEmbeddingProvider,
  validateFiniteVectors,
} from "./embedding-guard.js";
import { chunkParentChild, chunkSentenceWindow } from "./hierarchical-chunker.js";
import { SemanticChunker } from "./semantic-chunker.js";

export interface ReindexReport {
  readonly model_id: string;
  readonly dimension: number;
  readonly tenants_processed: number;
  readonly docs_scanned: number;
  readonly docs_reindexed: number;
  readonly docs_skipped: number;
  readonly chunks_written: number;
  readonly dry_run: boolean;
  readonly fingerprint_saved: boolean;
  readonly errors: readonly string[];
}

export interface ReindexCorpusOptions {
  sourceDocStore: DocumentStore;
  targetDocStore: DocumentStore;
  targetVectorIndex?: VectorIndex | null;
  newEmbedding: EmbeddingProvider;
  tenantIds: readonly string[];
  chunkStrategy?: ChunkStrategyKind;
  chunkMaxTokens?: number | null;
  chunkOverlapTokens?: number;
  dryRun?: boolean;
  skipDocIds?: ReadonlySet<string> | readonly string[] | null;
}

async function buildReindexChunks(
  doc: Document,
  embedding: EmbeddingProvider,
  options: {
    chunkStrategy: ChunkStrategyKind;
    chunkMaxTokens: number | null;
    chunkOverlapTokens: number;
  },
): Promise<Chunk[]> {
  if (options.chunkStrategy === "parent_child") {
    const parentToks = Math.max(256, options.chunkMaxTokens ?? 768);
    const childToks = Math.max(64, Math.min(160, Math.floor(parentToks / 3)));
    return chunkParentChild(doc, {
      parentMaxTokens: parentToks,
      childMaxTokens: childToks,
      childOverlapTokens: options.chunkOverlapTokens || 24,
    });
  }
  if (options.chunkStrategy === "sentence_window") {
    return chunkSentenceWindow(doc, { windowSentences: 2 });
  }
  if (options.chunkStrategy === "semantic") {
    const sem = new SemanticChunker(embedding, {
      maxTokens: options.chunkMaxTokens ?? 512,
    });
    return await sem.chunkDocument(doc);
  }
  return chunkMarkdownDocument(doc, {
    maxTokens: options.chunkMaxTokens,
    overlapTokens: options.chunkOverlapTokens,
  });
}

export async function reindexCorpus(options: ReindexCorpusOptions): Promise<ReindexReport> {
  const {
    sourceDocStore,
    targetDocStore,
    newEmbedding,
    tenantIds,
    chunkStrategy = "recursive",
    chunkMaxTokens = null,
    chunkOverlapTokens = 0,
    dryRun = false,
  } = options;
  const targetVectorIndex =
    options.targetVectorIndex ?? (targetDocStore as unknown as VectorIndex);
  const skipSet = new Set<string>(options.skipDocIds ?? []);

  // Fail-fast validation on the new embedding provider before touching any store
  await validateEmbeddingProvider(newEmbedding);

  let docsScanned = 0;
  let docsReindexed = 0;
  let docsSkipped = 0;
  let chunksWritten = 0;
  const errors: string[] = [];

  for (const tenantId of tenantIds) {
    const adminCtx = new RequestContext({
      tenant_id: tenantId,
      user_id: "system_reindexer",
      acl_roles: ["admin", "public"],
    });
    const docs = await sourceDocStore.listDocuments(adminCtx);
    for (const doc of docs) {
      docsScanned += 1;
      if (skipSet.has(doc.doc_id)) {
        docsSkipped += 1;
        continue;
      }
      try {
        const chunks = await buildReindexChunks(doc, newEmbedding, {
          chunkStrategy,
          chunkMaxTokens,
          chunkOverlapTokens,
        });
        if (dryRun) {
          docsReindexed += 1;
          chunksWritten += chunks.length;
          continue;
        }
        const texts = chunks.map((c) => c.index_text || c.content);
        const vectors =
          texts.length > 0 ? await newEmbedding.embed(texts, { role: "document" }) : [];
        if (vectors.length > 0) {
          await validateFiniteVectors(vectors, { expectedDim: newEmbedding.dimension });
        }
        const embeddedChunks: Chunk[] = chunks.map((c, idx) => ({
          ...c,
          embedding: vectors[idx] ?? null,
        }));
        await targetDocStore.upsertDocument(doc, embeddedChunks, { callerCtx: adminCtx });
        if ((targetVectorIndex as unknown) !== (targetDocStore as unknown)) {
          await targetVectorIndex.upsertChunks(embeddedChunks, { callerCtx: adminCtx });
        }
        docsReindexed += 1;
        chunksWritten += embeddedChunks.length;
      } catch (err) {
        errors.push(`${tenantId}/${doc.doc_id}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  let fingerprintSaved = false;
  if (!dryRun) {
    const storeLike = targetDocStore as unknown as {
      setMetaKv?: (key: string, value: string) => Promise<void>;
    };
    if (typeof storeLike.setMetaKv === "function") {
      const gate = new VectorSpaceProvenanceGate();
      const fp = await gate.captureFingerprint(newEmbedding);
      await storeLike.setMetaKv("vector_space_provenance_v1", serializeVectorSpaceFingerprint(fp));
      fingerprintSaved = true;
    }
  }

  return {
    model_id: newEmbedding.model_id,
    dimension: newEmbedding.dimension,
    tenants_processed: tenantIds.length,
    docs_scanned: docsScanned,
    docs_reindexed: docsReindexed,
    docs_skipped: docsSkipped,
    chunks_written: chunksWritten,
    dry_run: dryRun,
    fingerprint_saved: fingerprintSaved,
    errors,
  };
}
