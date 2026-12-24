/**
 * Generic document ingestion/seeding helper for MeowRAG (zero bundled domain corpus).
 */

import { EmbeddingDimensionMismatchError } from "../domain/errors.js";
import type { Chunk, Document } from "../domain/models.js";
import type { DocumentStore, EmbeddingProvider, VectorIndex } from "../domain/protocols.js";
import { chunkMarkdownDocument, validateEmbeddingProvider } from "../ingestion/chunking.js";

export const DEFAULT_TENANT_ID = "tenant_default";

export async function seedDocuments(options: {
  docStore: DocumentStore;
  vectorIndex: VectorIndex;
  embedding: EmbeddingProvider;
  documents: readonly Document[];
}): Promise<number> {
  await validateEmbeddingProvider(options.embedding);
  let totalChunks = 0;
  for (const doc of options.documents) {
    const chunks = chunkMarkdownDocument(doc);
    if (chunks.length === 0) {
      await options.docStore.upsertDocument(doc, []);
      continue;
    }
    const vectors = await options.embedding.embed(
      chunks.map((c) => c.index_text || c.content),
      { role: "document" },
    );
    if (vectors.length !== chunks.length) {
      throw new EmbeddingDimensionMismatchError(
        `Embedding provider '${options.embedding.model_id}' returned ${vectors.length} vectors for ${chunks.length} chunks.`,
      );
    }
    const embeddedChunks: Chunk[] = chunks.map((c, idx) => ({
      ...c,
      embedding: vectors[idx] ?? null,
    }));
    await options.docStore.upsertDocument(doc, embeddedChunks);
    await options.vectorIndex.upsertChunks(embeddedChunks);
    totalChunks += embeddedChunks.length;
  }
  return totalChunks;
}
