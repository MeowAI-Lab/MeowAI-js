/**
 * Dual-route multimodal image ingestion & tiered hot/cold image library (Phase D).
 *
 * Route 1 (Production-safest):
 *   Extract images (e.g. from DOCX `word/media/*`) -> optional preprocess hook (deskew/stamp removal)
 *   -> strip EXIF/metadata -> persist to `MediaAssetStore` -> call pluggable `VLMImageDescriber`
 *   -> embed descriptive + OCR text -> attach structured `ImageAssetRef` to `Chunk.metadata["images"]`
 *   (NEVER exposing raw `![...](url)` in LLM Markdown output, preserving the anti-exfiltration gate).
 *
 * Route 2 (Cross-modal native vector):
 *   Optional `MultimodalEmbeddingProvider` (`embedImage` / `embedText`) for image-to-image &
 *   text-to-image similarity search in `TieredImageLibrary`.
 */

import crypto from "node:crypto";
import path from "node:path";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import {
  ContentStatus,
  TaintLevel,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type ImageAssetRef,
  type RetrievedEvidence,
} from "../domain/models.js";
import type {
  DocumentStore,
  EmbeddingProvider,
  GraphOrTreeRetrieverProtocol,
  MediaAssetStore,
  MultimodalEmbeddingProvider,
  VectorIndex,
} from "../domain/protocols.js";
import { tokenizeCjkAndWords } from "../gateway/mock-provider.js";
import { cosineSimilarity } from "../storage/memory-store.js";
import { safeExtractZipBytes, stripDocumentMetadata } from "./security.js";

export type VLMImageDescriber = (
  imageBytes: Buffer,
  options: { mimeType: string; filename: string; pageNo: number | null },
) => Promise<string>;

export type ImagePreprocessHook = (
  imageBytes: Buffer,
  options: { mimeType: string; filename: string },
) => Promise<Buffer> | Buffer;

export interface ExtractedImage {
  filename: string;
  mime_type: string;
  data: Buffer;
  page_no: number | null;
}

export interface ImageIngestResult {
  doc_id: string;
  images_ingested: number;
  assets: ImageAssetRef[];
  chunks: Chunk[];
}

const IMAGE_EXT_MIME: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
};

function guessMimeType(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  return IMAGE_EXT_MIME[ext] ?? "application/octet-stream";
}

/**
 * Safely extract embedded media files (`word/media/*`) from a DOCX archive using `safeExtractZipBytes`.
 */
export function extractDocxImages(
  docxBytes: Buffer | Uint8Array,
  options: { maxImages?: number } = {},
): ExtractedImage[] {
  const maxImages = options.maxImages ?? 64;
  const entries = safeExtractZipBytes(docxBytes);
  const out: ExtractedImage[] = [];
  const names = Object.keys(entries).sort();
  for (const name of names) {
    if (out.length >= maxImages) break;
    const normalized = name.replace(/\\/g, "/");
    if (!normalized.toLowerCase().startsWith("word/media/")) continue;
    const ext = path.extname(normalized).toLowerCase();
    const mimeType = IMAGE_EXT_MIME[ext];
    if (!mimeType) continue;
    const data = entries[name];
    if (!data || data.length === 0) continue;
    out.push({
      filename: path.basename(normalized),
      mime_type: mimeType,
      data,
      page_no: null,
    });
  }
  return out;
}

/**
 * Route 1 ingestion pipeline: preprocess -> strip EXIF -> persist binary -> VLM describe ->
 * text-vectorize -> index chunks with structured `Chunk.metadata["images"]`.
 */
export async function ingestDocumentImages(options: {
  ctx: RequestContext;
  docId: string;
  title: string;
  images: readonly ExtractedImage[];
  mediaStore: MediaAssetStore;
  vlmDescriber: VLMImageDescriber;
  embeddingProvider: EmbeddingProvider;
  docStore: DocumentStore;
  vectorIndex: VectorIndex;
  category?: string;
  aclRoles?: Iterable<string>;
  tier?: "hot_curated" | "long_tail";
  preprocessHook?: ImagePreprocessHook | null;
}): Promise<ImageIngestResult> {
  const {
    ctx,
    docId,
    title,
    images,
    mediaStore,
    vlmDescriber,
    embeddingProvider,
    docStore,
    vectorIndex,
  } = options;
  const category = options.category ?? "image_catalog";
  const aclRoles = new Set(options.aclRoles ?? ["public"]);
  const tier = options.tier ?? "long_tail";
  const preprocessHook = options.preprocessHook ?? null;

  const assets: ImageAssetRef[] = [];
  const chunks: Chunk[] = [];
  const docSections: string[] = [];

  for (let i = 0; i < images.length; i += 1) {
    const img = images[i]!;
    let processed = Buffer.from(img.data);
    if (preprocessHook) {
      processed = Buffer.from(
        await preprocessHook(processed, { mimeType: img.mime_type, filename: img.filename }),
      );
    }
    const [stripped] = stripDocumentMetadata(processed, { filename: img.filename });

    const digest = crypto.createHash("sha256").update(stripped).digest("hex").slice(0, 12);
    const ext = path.extname(img.filename).toLowerCase() || ".bin";
    const safeDocPrefix = docId.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 40);
    const assetId = `${safeDocPrefix}_img_${i}_${digest}${ext}`;

    const [assetUri, imageUrl] = await mediaStore.putAsset(ctx.tenant_id, assetId, stripped, {
      mimeType: img.mime_type,
      metadata: {
        doc_id: docId,
        filename: img.filename,
        page_no: img.page_no,
        tier,
      },
    });

    const caption = (
      await vlmDescriber(stripped, {
        mimeType: img.mime_type,
        filename: img.filename,
        pageNo: img.page_no,
      })
    ).trim();

    const assetRef: ImageAssetRef = {
      asset_id: assetId,
      asset_uri: assetUri,
      image_url: imageUrl,
      mime_type: img.mime_type || guessMimeType(img.filename),
      page_no: img.page_no,
      caption,
      tier,
    };
    assets.push(assetRef);

    const content = `[Image ${i + 1}: ${img.filename}] ${caption}`;
    docSections.push(content);
    chunks.push(
      createChunk({
        chunk_id: `${docId}#img_${i}`,
        doc_id: docId,
        tenant_id: ctx.tenant_id,
        title,
        section_path: `images/${img.filename}`,
        content,
        index_text: `${title} ${img.filename} ${caption}`,
        start_line: i + 1,
        end_line: i + 1,
        page_no: img.page_no,
        acl_roles: aclRoles,
        taint_level: TaintLevel.TRUSTED,
        metadata: {
          images: [assetRef],
          image_tier: tier,
        },
      }),
    );
  }

  if (chunks.length > 0) {
    const vectors = await embeddingProvider.embed(
      chunks.map((c) => c.index_text || c.content),
      { role: "document" },
    );
    for (let i = 0; i < chunks.length; i += 1) {
      chunks[i]!.embedding = vectors[i] ?? null;
    }
    const doc = createDocument({
      doc_id: docId,
      tenant_id: ctx.tenant_id,
      title,
      category,
      content: docSections.join("\n\n"),
      acl_roles: aclRoles,
      status: ContentStatus.READY,
      metadata: {
        image_count: assets.length,
        images: assets,
      },
    });
    await docStore.upsertDocument(doc, chunks, { callerCtx: ctx });
    await vectorIndex.upsertChunks(chunks, { callerCtx: ctx });
  }

  return {
    doc_id: docId,
    images_ingested: assets.length,
    assets,
    chunks,
  };
}

interface TieredImageEntry {
  tenant_id: string;
  asset_ref: ImageAssetRef;
  acl_roles: Set<string>;
  keywords: string[];
  caption: string;
  multimodal_vector: number[] | null;
  vlm_hydrated: boolean;
}

/**
 * Hot/Cold tiered image library implementing `GraphOrTreeRetrieverProtocol`.
 *
 * - `hot_curated`: pre-annotated official diagrams/step images returned in milliseconds with
 *   ZERO live VLM calls.
 * - `long_tail`: lazy-described on demand ONLY when hot tier misses, with results cached.
 * - Optional Route 2 (`MultimodalEmbeddingProvider`): supports `searchByImage(...)` and
 *   cross-modal text-to-image scoring.
 */
export class TieredImageLibrary implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name = "tiered_image_library";

  private readonly mediaStore: MediaAssetStore;
  private readonly vlmDescriber: VLMImageDescriber | null;
  private readonly multimodalEmbedder: MultimodalEmbeddingProvider | null;
  private readonly hotEntries = new Map<string, TieredImageEntry>();
  private readonly coldEntries = new Map<string, TieredImageEntry>();
  private liveVlmCalls = 0;

  public constructor(options: {
    mediaStore: MediaAssetStore;
    vlmDescriber?: VLMImageDescriber | null;
    multimodalEmbedder?: MultimodalEmbeddingProvider | null;
  }) {
    this.mediaStore = options.mediaStore;
    this.vlmDescriber = options.vlmDescriber ?? null;
    this.multimodalEmbedder = options.multimodalEmbedder ?? null;
  }

  public getLiveVlmCallCount(): number {
    return this.liveVlmCalls;
  }

  private static entryKey(tenantId: string, assetId: string): string {
    return `${tenantId}\0${assetId}`;
  }

  public async registerHotImage(options: {
    ctx: RequestContext;
    assetId: string;
    data: Buffer | Uint8Array;
    mimeType: string;
    caption: string;
    keywords?: readonly string[];
    aclRoles?: Iterable<string>;
    pageNo?: number | null;
  }): Promise<ImageAssetRef> {
    const [stripped] = stripDocumentMetadata(options.data, { filename: options.assetId });
    const [assetUri, imageUrl] = await this.mediaStore.putAsset(
      options.ctx.tenant_id,
      options.assetId,
      stripped,
      { mimeType: options.mimeType, metadata: { tier: "hot_curated" } },
    );
    const assetRef: ImageAssetRef = {
      asset_id: options.assetId,
      asset_uri: assetUri,
      image_url: imageUrl,
      mime_type: options.mimeType,
      page_no: options.pageNo ?? null,
      caption: options.caption,
      tier: "hot_curated",
    };

    let mmVec: number[] | null = null;
    if (this.multimodalEmbedder) {
      const vecs = await this.multimodalEmbedder.embedImage([stripped]);
      mmVec = vecs[0] ?? null;
    }

    this.hotEntries.set(TieredImageLibrary.entryKey(options.ctx.tenant_id, options.assetId), {
      tenant_id: options.ctx.tenant_id,
      asset_ref: assetRef,
      acl_roles: new Set(options.aclRoles ?? ["public"]),
      keywords: [...(options.keywords ?? [])],
      caption: options.caption,
      multimodal_vector: mmVec,
      vlm_hydrated: true,
    });
    return assetRef;
  }

  public async registerLongTailImage(options: {
    ctx: RequestContext;
    assetId: string;
    data: Buffer | Uint8Array;
    mimeType: string;
    keywords?: readonly string[];
    aclRoles?: Iterable<string>;
    pageNo?: number | null;
  }): Promise<ImageAssetRef> {
    const [stripped] = stripDocumentMetadata(options.data, { filename: options.assetId });
    const [assetUri, imageUrl] = await this.mediaStore.putAsset(
      options.ctx.tenant_id,
      options.assetId,
      stripped,
      { mimeType: options.mimeType, metadata: { tier: "long_tail" } },
    );
    const assetRef: ImageAssetRef = {
      asset_id: options.assetId,
      asset_uri: assetUri,
      image_url: imageUrl,
      mime_type: options.mimeType,
      page_no: options.pageNo ?? null,
      caption: "",
      tier: "long_tail",
    };

    let mmVec: number[] | null = null;
    if (this.multimodalEmbedder) {
      const vecs = await this.multimodalEmbedder.embedImage([stripped]);
      mmVec = vecs[0] ?? null;
    }

    this.coldEntries.set(TieredImageLibrary.entryKey(options.ctx.tenant_id, options.assetId), {
      tenant_id: options.ctx.tenant_id,
      asset_ref: assetRef,
      acl_roles: new Set(options.aclRoles ?? ["public"]),
      keywords: [...(options.keywords ?? [])],
      caption: "",
      multimodal_vector: mmVec,
      vlm_hydrated: false,
    });
    return assetRef;
  }

  public async indexDocument(
    _ctx: RequestContext,
    _doc: Document,
    _chunks: readonly Chunk[],
  ): Promise<void> {
    // Images are registered explicitly via registerHotImage / registerLongTailImage.
  }

  private scoreEntryLexical(queryTokens: ReadonlySet<string>, entry: TieredImageEntry): number {
    if (queryTokens.size === 0) return 0;
    const text = `${entry.caption} ${entry.keywords.join(" ")} ${entry.asset_ref.asset_id}`;
    const docTokens = new Set(tokenizeCjkAndWords(text));
    if (docTokens.size === 0) return 0;
    let overlap = 0;
    for (const t of queryTokens) {
      if (docTokens.has(t)) overlap += 1;
    }
    return overlap / queryTokens.size;
  }

  private toEvidence(entry: TieredImageEntry, score: number): RetrievedEvidence {
    const ref = entry.asset_ref;
    const chunk = createChunk({
      chunk_id: `img:${ref.asset_id}`,
      doc_id: `image_library:${ref.asset_id}`,
      tenant_id: entry.tenant_id,
      title: ref.asset_id,
      section_path: `images/${ref.tier}`,
      content: entry.caption || `[Image ${ref.asset_id}]`,
      index_text: entry.caption || ref.asset_id,
      page_no: ref.page_no ?? null,
      acl_roles: entry.acl_roles,
      metadata: {
        images: [ref],
        image_tier: ref.tier,
        pre_boost_score: score,
      },
    });
    return createRetrievedEvidence({
      chunk,
      score,
      source_engine: this.engine_name,
    });
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = Math.max(1, options.topK ?? 5);
    const qTokens = new Set(tokenizeCjkAndWords(query));
    let qVec: number[] | null = null;
    if (this.multimodalEmbedder) {
      const vecs = await this.multimodalEmbedder.embedText([query]);
      qVec = vecs[0] ?? null;
    }

    const scoreCandidate = (entry: TieredImageEntry): number => {
      const lex = this.scoreEntryLexical(qTokens, entry);
      const vec =
        qVec && entry.multimodal_vector
          ? Math.max(0, cosineSimilarity(qVec, entry.multimodal_vector))
          : 0;
      return Math.max(lex, vec);
    };

    // 1. Hot curated tier first (zero live VLM calls)
    const hotHits: Array<{ entry: TieredImageEntry; score: number }> = [];
    for (const entry of this.hotEntries.values()) {
      if (entry.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(entry.acl_roles)) continue;
      const score = scoreCandidate(entry);
      if (score > 0.05) {
        hotHits.push({ entry, score });
      }
    }
    if (hotHits.length > 0) {
      hotHits.sort((a, b) => b.score - a.score);
      return hotHits.slice(0, topK).map((h) => this.toEvidence(h.entry, h.score));
    }

    // 2. Cold long-tail tier (lazy VLM hydration only on hot miss)
    const coldHits: Array<{ entry: TieredImageEntry; score: number }> = [];
    for (const entry of this.coldEntries.values()) {
      if (entry.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(entry.acl_roles)) continue;

      if (!entry.vlm_hydrated && this.vlmDescriber) {
        const stored = await this.mediaStore.getAsset(entry.tenant_id, entry.asset_ref.asset_id);
        if (stored) {
          const [rawBytes, mimeType] = stored;
          this.liveVlmCalls += 1;
          const desc = (
            await this.vlmDescriber(rawBytes, {
              mimeType,
              filename: entry.asset_ref.asset_id,
              pageNo: entry.asset_ref.page_no ?? null,
            })
          ).trim();
          entry.caption = desc;
          entry.asset_ref = { ...entry.asset_ref, caption: desc };
          entry.vlm_hydrated = true;
        }
      }

      const score = scoreCandidate(entry);
      if (score > 0.05) {
        coldHits.push({ entry, score });
      }
    }

    coldHits.sort((a, b) => b.score - a.score);
    return coldHits.slice(0, topK).map((h) => this.toEvidence(h.entry, h.score));
  }

  /**
   * Route 2: Image-to-Image cross-modal similarity search (requires `MultimodalEmbeddingProvider`).
   */
  public async searchByImage(
    ctx: RequestContext,
    queryImage: Buffer | Uint8Array,
    options: { topK?: number } = {},
  ): Promise<RetrievedEvidence[]> {
    if (!this.multimodalEmbedder) {
      throw new TenantAccessDeniedError(
        "MultimodalEmbeddingProvider is not configured for image-to-image search.",
      );
    }
    const topK = Math.max(1, options.topK ?? 5);
    const vecs = await this.multimodalEmbedder.embedImage([queryImage]);
    const qVec = vecs[0];
    if (!qVec) return [];

    const scored: Array<{ entry: TieredImageEntry; score: number }> = [];
    for (const entry of [...this.hotEntries.values(), ...this.coldEntries.values()]) {
      if (entry.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(entry.acl_roles)) continue;
      if (!entry.multimodal_vector) continue;
      const sim = cosineSimilarity(qVec, entry.multimodal_vector);
      if (sim > 0) {
        scored.push({ entry, score: sim });
      }
    }
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, topK).map((h) => this.toEvidence(h.entry, h.score));
  }
}
