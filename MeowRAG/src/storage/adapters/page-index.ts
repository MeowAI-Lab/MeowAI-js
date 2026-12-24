/**
 * Runnable Optional Module #2B (Wave 4 P7): Vectorless Hierarchical PageIndex Tree Retriever.
 *
 * Inspired by VectifyAI/PageIndex:
 * - Builds a true multi-level nested heading tree per document (`Root -> H1 -> H2 -> H3`)
 *   without requiring any vector embeddings.
 * - Supports beam-width pruning (`beamWidth`) AND an optional async `llmBranchSelector`
 *   callback for reasoning-guided tree navigation under strict tenant & ACL Pre-Filtering.
 */

import type { RequestContext } from "../../domain/context.js";
import {
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../../domain/models.js";
import type { DocumentStore, GraphOrTreeRetrieverProtocol } from "../../domain/protocols.js";
import { tokenizeCjkAndWords } from "../../gateway/mock-provider.js";
import { chunkMarkdownDocument } from "../../ingestion/chunking.js";
import { evaluateFilterAst, type FilterGroup } from "../../retrieval/query-intelligence.js";

export type LLMBranchSelector = (
  query: string,
  candidates: Array<Record<string, string>>,
) => Promise<string[]>;

export interface TreeNode {
  node_id: string;
  title: string;
  section_path: string;
  tenant_id: string;
  doc_id: string;
  acl_roles: ReadonlySet<string>;
  category: string;
  depth: number;
  chunk: Chunk | null;
  children: TreeNode[];
}

function intersectionSize(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  let count = 0;
  for (const item of a) {
    if (b.has(item)) {
      count += 1;
    }
  }
  return count;
}

export class PageIndexTreeRetriever implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  private readonly beamWidth: number;
  private readonly llmBranchSelector: LLMBranchSelector | null;
  private readonly roots = new Map<string, TreeNode>();

  public constructor(
    options: {
      engineName?: string;
      beamWidth?: number;
      llmBranchSelector?: LLMBranchSelector | null;
    } = {},
  ) {
    this.engine_name = options.engineName ?? "page_index_tree";
    this.beamWidth = Math.max(1, options.beamWidth ?? 4);
    this.llmBranchSelector = options.llmBranchSelector ?? null;
  }

  private rootKey(tenantId: string, docId: string): string {
    return `${tenantId}\u0000${docId}`;
  }

  public async rebuildFromStore(docStore: DocumentStore, ctx: RequestContext): Promise<number> {
    const docs = await docStore.listDocuments(ctx);
    let rebuilt = 0;
    const storeLike = docStore as unknown as {
      getDocumentChunks?: (c: RequestContext, docId: string) => Promise<Chunk[]>;
    };
    for (const doc of docs) {
      let chunks: Chunk[] = [];
      if (typeof storeLike.getDocumentChunks === "function") {
        chunks = await storeLike.getDocumentChunks(ctx, doc.doc_id);
      }
      if (chunks.length === 0) {
        chunks = chunkMarkdownDocument(doc);
      }
      await this.indexDocument(ctx, doc, chunks);
      rebuilt += 1;
    }
    return rebuilt;
  }

  public async indexDocument(
    ctx: RequestContext,
    doc: Document,
    chunks: readonly Chunk[],
  ): Promise<void> {
    if (doc.tenant_id !== ctx.tenant_id) {
      throw new Error("Cannot index document outside caller tenant.");
    }

    const root: TreeNode = {
      node_id: `root::${doc.doc_id}`,
      title: doc.title,
      section_path: doc.title,
      tenant_id: doc.tenant_id,
      doc_id: doc.doc_id,
      acl_roles: doc.acl_roles,
      category: doc.category,
      depth: 0,
      chunk: null,
      children: [],
    };
    const nodeIndex = new Map<string, TreeNode>([[doc.title, root]]);
    let counter = 0;

    for (const rawCh of chunks) {
      const ch =
        rawCh.metadata["category"] === undefined
          ? { ...rawCh, metadata: { ...rawCh.metadata, category: doc.category } }
          : rawCh;
      const rawPath = ch.section_path || doc.title;
      const segments = rawPath
        .split(" › ")
        .map((s) => s.trim())
        .filter(Boolean);
      const effectiveSegments = segments.length > 0 ? segments : [doc.title];

      let parent = root;
      const accParts: string[] = [];
      for (let i = 0; i < effectiveSegments.length; i += 1) {
        const seg = effectiveSegments[i]!;
        const depthIdx = i + 1;
        accParts.push(seg);
        const key = accParts.join(" › ");
        if (key === doc.title && depthIdx === 1) {
          parent = root;
          continue;
        }
        let existing = nodeIndex.get(key);
        if (!existing) {
          counter += 1;
          existing = {
            node_id: `sec::${doc.doc_id}::${counter}`,
            title: seg,
            section_path: key,
            tenant_id: doc.tenant_id,
            doc_id: doc.doc_id,
            acl_roles: ch.acl_roles,
            category: doc.category,
            depth: depthIdx,
            chunk: null,
            children: [],
          };
          nodeIndex.set(key, existing);
          parent.children.push(existing);
        } else {
          existing.acl_roles = new Set([...existing.acl_roles, ...ch.acl_roles]);
        }
        parent = existing;
      }

      const leaf: TreeNode = {
        node_id: ch.chunk_id,
        title: ch.title,
        section_path: ch.section_path,
        tenant_id: ch.tenant_id,
        doc_id: ch.doc_id,
        acl_roles: ch.acl_roles,
        category: doc.category,
        depth: parent.depth + 1,
        chunk: ch,
        children: [],
      };
      parent.children.push(leaf);
    }

    this.roots.set(this.rootKey(doc.tenant_id, doc.doc_id), root);
  }

  public dumpTreeOutline(ctx: RequestContext, docId: string): Record<string, unknown> | null {
    const root = this.roots.get(this.rootKey(ctx.tenant_id, docId));
    if (!root || !ctx.canAccessRoles(root.acl_roles)) {
      return null;
    }

    const serialize = (node: TreeNode): Record<string, unknown> => ({
      node_id: node.node_id,
      title: node.title,
      depth: node.depth,
      is_leaf: node.chunk !== null,
      children: node.children
        .filter((child) => ctx.canAccessRoles(child.acl_roles))
        .map((child) => serialize(child)),
    });

    return serialize(root);
  }

  private collectLeaves(node: TreeNode, ctx: RequestContext): TreeNode[] {
    const out: TreeNode[] = [];
    for (const child of node.children) {
      if (!ctx.canAccessRoles(child.acl_roles)) {
        continue;
      }
      if (child.chunk !== null) {
        out.push(child);
      } else {
        out.push(...this.collectLeaves(child, ctx));
      }
    }
    return out;
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 6;
    const category = options.category ?? null;
    const activeFilter =
      options.metadataFilter &&
      typeof options.metadataFilter === "object" &&
      "predicates" in options.metadataFilter
        ? (options.metadataFilter as FilterGroup)
        : null;
    const qTokens = new Set(tokenizeCjkAndWords(query));
    if (qTokens.size === 0) {
      return [];
    }

    const scoredLeaves: RetrievedEvidence[] = [];
    for (const root of this.roots.values()) {
      if (root.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(root.acl_roles)) {
        continue;
      }
      if (category !== null && root.category !== category) {
        continue;
      }

      const rootTokens = new Set(tokenizeCjkAndWords(root.title));
      const rootBonus = 0.2 * (intersectionSize(qTokens, rootTokens) / qTokens.size);

      const branches = root.children.filter(
        (c) => c.chunk === null && ctx.canAccessRoles(c.acl_roles),
      );
      const directLeaves = root.children.filter(
        (c) => c.chunk !== null && ctx.canAccessRoles(c.acl_roles),
      );

      let selectedBranches: TreeNode[];
      if (this.llmBranchSelector && branches.length > 0) {
        const candidates = branches.map((b) => ({
          node_id: b.node_id,
          title: b.title,
          section_path: b.section_path,
        }));
        const chosenIds = new Set(await this.llmBranchSelector(query, candidates));
        const matched = branches.filter((b) => chosenIds.has(b.node_id));
        selectedBranches = matched.length > 0 ? matched : branches.slice(0, this.beamWidth);
      } else {
        const scoredBranches = branches.map((b) => {
          const secOverlap = intersectionSize(qTokens, new Set(tokenizeCjkAndWords(b.section_path)));
          let leafSum = 0;
          for (const lv of this.collectLeaves(b, ctx)) {
            if (lv.chunk) {
              leafSum += intersectionSize(qTokens, new Set(tokenizeCjkAndWords(lv.chunk.content)));
            }
          }
          return { branch: b, score: secOverlap + 0.25 * leafSum };
        });
        scoredBranches.sort((a, b) => b.score - a.score);
        selectedBranches = scoredBranches.slice(0, this.beamWidth).map((x) => x.branch);
      }

      const candidateLeaves: Array<[number, TreeNode]> = [];
      for (const lv of directLeaves) {
        candidateLeaves.push([0.0, lv]);
      }
      for (const br of selectedBranches) {
        const brTokens = new Set(tokenizeCjkAndWords(br.section_path));
        const brScore = 0.35 * (intersectionSize(qTokens, brTokens) / qTokens.size);
        for (const lv of this.collectLeaves(br, ctx)) {
          const lvSecTokens = new Set(tokenizeCjkAndWords(lv.section_path));
          const secScore = Math.max(
            brScore,
            0.35 * (intersectionSize(qTokens, lvSecTokens) / qTokens.size),
          );
          candidateLeaves.push([secScore, lv]);
        }
      }

      for (const [branchScore, leaf] of candidateLeaves) {
        if (!leaf.chunk) {
          continue;
        }
        if (activeFilter !== null) {
          const probe = createRetrievedEvidence({
            chunk: leaf.chunk,
            score: 0,
            source_engine: this.engine_name,
          });
          if (!evaluateFilterAst(probe, activeFilter)) {
            continue;
          }
        }
        const leafTokens = new Set(tokenizeCjkAndWords(leaf.chunk.content));
        const leafOverlap = intersectionSize(qTokens, leafTokens) / qTokens.size;
        const total = rootBonus + branchScore + 0.65 * leafOverlap;
        if (total > 0.05) {
          scoredLeaves.push(
            createRetrievedEvidence({
              chunk: leaf.chunk,
              score: Number(Math.min(1.0, total).toFixed(6)),
              source_engine: this.engine_name,
            }),
          );
        }
      }
    }

    scoredLeaves.sort((a, b) => b.score - a.score);
    return scoredLeaves.slice(0, topK);
  }
}
