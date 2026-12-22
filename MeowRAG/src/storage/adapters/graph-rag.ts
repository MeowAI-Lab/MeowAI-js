/**
 * Runnable Optional Module #2A (Wave 4 P7): GraphRAG Entity-Relation + Community Summary Retriever.
 *
 * Implements `GraphOrTreeRetrieverProtocol` with:
 * - Domain entity extraction (deterministic regex + optional async LLM entity extractor hook).
 * - Tenant-scoped entity co-occurrence graph with 2-hop ACL pre-filtered local retrieval.
 * - Community clustering (optional `graphology` when installed, or deterministic BFS connected-component fallback)
 *   + hierarchical `CommunitySummary` generation for cross-document global synthesis (`globalSearch`).
 */

import type { RequestContext } from "../../domain/context.js";
import {
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../../domain/models.js";
import type { GraphOrTreeRetrieverProtocol } from "../../domain/protocols.js";

export type LLMEntityExtractor = (text: string) => Promise<Set<string> | string[]>;
export type LLMCommunitySummarizer = (
  entities: string[],
  snippets: string[],
) => Promise<string>;

const ENTITY_PATTERNS: readonly RegExp[] = [
  /\b[A-Z]{2,5}-[A-Z0-9-]+\b/g,
  /\bERR-[A-Z0-9-]+\b/g,
  /\b(?:PROTO-[A-Z0-9]+|HTTP\/2|MQTT|gRPC|REST|GraphQL|OAuth2|TLS)\b/gi,
  /(?:服务条款|SLA|合规|审批|规范|故障码)/g,
];

export function extractDomainEntities(
  text: string,
  extraPatterns: readonly RegExp[] = [],
): Set<string> {
  const found = new Set<string>();
  for (const pat of [...ENTITY_PATTERNS, ...extraPatterns]) {
    const flags = pat.flags.includes("g") ? pat.flags : `${pat.flags}g`;
    const re = new RegExp(pat.source, flags);
    for (const m of text.matchAll(re)) {
      const normalized = m[0].replace(/\s+/g, " ").trim().toUpperCase();
      if (normalized) {
        found.add(normalized);
      }
    }
  }
  return found;
}

export const extractEntities = extractDomainEntities;

export interface CommunitySummary {
  readonly community_id: string;
  readonly tenant_id: string;
  readonly entities: readonly string[];
  readonly doc_ids: readonly string[];
  readonly acl_roles: ReadonlySet<string>;
  readonly summary: string;
  readonly member_chunk_ids: readonly string[];
}

export class LightweightGraphRAGRetriever implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  private readonly extraPatterns: readonly RegExp[];
  private readonly llmEntityExtractor: LLMEntityExtractor | null;
  private readonly llmSummarizer: LLMCommunitySummarizer | null;
  private readonly edges = new Map<string, Map<string, Map<string, number>>>();
  private readonly entityChunks = new Map<string, Map<string, Chunk[]>>();
  private readonly docIndex = new Map<
    string,
    Map<string, Array<{ chunk: Chunk; entities: string[] }>>
  >();
  private readonly communities = new Map<string, CommunitySummary[]>();

  public constructor(
    options: {
      engineName?: string;
      extraPatterns?: readonly RegExp[];
      llmEntityExtractor?: LLMEntityExtractor | null;
      llmSummarizer?: LLMCommunitySummarizer | null;
    } = {},
  ) {
    this.engine_name = options.engineName ?? "graph_rag";
    this.extraPatterns = options.extraPatterns ?? [];
    this.llmEntityExtractor = options.llmEntityExtractor ?? null;
    this.llmSummarizer = options.llmSummarizer ?? null;
  }

  private getTenantEdges(tenantId: string): Map<string, Map<string, number>> {
    let m = this.edges.get(tenantId);
    if (!m) {
      m = new Map();
      this.edges.set(tenantId, m);
    }
    return m;
  }

  private getTenantChunks(tenantId: string): Map<string, Chunk[]> {
    let m = this.entityChunks.get(tenantId);
    if (!m) {
      m = new Map();
      this.entityChunks.set(tenantId, m);
    }
    return m;
  }

  private rebuildTenantGraph(tenantId: string): void {
    const tenantEdges = new Map<string, Map<string, number>>();
    const tenantChunks = new Map<string, Chunk[]>();
    const docsMap = this.docIndex.get(tenantId);
    if (docsMap) {
      for (const entries of docsMap.values()) {
        for (const { chunk, entities } of entries) {
          for (const ent of entities) {
            const arr = tenantChunks.get(ent) ?? [];
            arr.push(chunk);
            tenantChunks.set(ent, arr);
          }
          for (let i = 0; i < entities.length; i += 1) {
            const a = entities[i]!;
            let aMap = tenantEdges.get(a);
            if (!aMap) {
              aMap = new Map();
              tenantEdges.set(a, aMap);
            }
            for (let j = i + 1; j < entities.length; j += 1) {
              const b = entities[j]!;
              let bMap = tenantEdges.get(b);
              if (!bMap) {
                bMap = new Map();
                tenantEdges.set(b, bMap);
              }
              aMap.set(b, (aMap.get(b) ?? 0) + 1);
              bMap.set(a, (bMap.get(a) ?? 0) + 1);
            }
          }
        }
      }
    }
    this.edges.set(tenantId, tenantEdges);
    this.entityChunks.set(tenantId, tenantChunks);
  }

  public async indexDocument(
    ctx: RequestContext,
    doc: Document,
    chunks: readonly Chunk[],
  ): Promise<void> {
    if (doc.tenant_id !== ctx.tenant_id) {
      throw new Error("Cannot index document outside caller tenant.");
    }

    let docsMap = this.docIndex.get(doc.tenant_id);
    if (!docsMap) {
      docsMap = new Map();
      this.docIndex.set(doc.tenant_id, docsMap);
    }

    const entries: Array<{ chunk: Chunk; entities: string[] }> = [];
    for (const ch of chunks) {
      const entSet = extractDomainEntities(`${ch.title} ${ch.content}`, this.extraPatterns);
      if (this.llmEntityExtractor) {
        const llmEnts = await this.llmEntityExtractor(`${ch.title}\n${ch.content}`);
        for (const e of llmEnts) {
          const clean = e.trim().toUpperCase();
          if (clean) entSet.add(clean);
        }
      }
      entries.push({ chunk: ch, entities: [...entSet].sort() });
    }
    docsMap.set(doc.doc_id, entries);

    this.rebuildTenantGraph(doc.tenant_id);
    await this.rebuildCommunities(doc.tenant_id);
  }

  public async removeDocument(ctx: RequestContext, docId: string): Promise<boolean> {
    const docsMap = this.docIndex.get(ctx.tenant_id);
    if (!docsMap || !docsMap.has(docId)) {
      return false;
    }
    docsMap.delete(docId);
    this.rebuildTenantGraph(ctx.tenant_id);
    await this.rebuildCommunities(ctx.tenant_id);
    return true;
  }

  private clusterEntities(tenantId: string): string[][] {
    const adj = this.edges.get(tenantId) ?? new Map<string, Map<string, number>>();
    const chunkMap = this.entityChunks.get(tenantId) ?? new Map<string, Chunk[]>();
    const nodeSet = new Set<string>([...chunkMap.keys(), ...adj.keys()]);
    const allNodes = [...nodeSet].sort();
    if (allNodes.length === 0) {
      return [];
    }

    // Deterministic connected-component BFS clustering
    const visited = new Set<string>();
    const clusters: string[][] = [];
    for (const node of allNodes) {
      if (visited.has(node)) {
        continue;
      }
      const comp: string[] = [];
      const queue: string[] = [node];
      visited.add(node);
      while (queue.length > 0) {
        const cur = queue.shift()!;
        comp.push(cur);
        const nbrs = adj.get(cur);
        if (nbrs) {
          for (const nbr of [...nbrs.keys()].sort()) {
            if (!visited.has(nbr)) {
              visited.add(nbr);
              queue.push(nbr);
            }
          }
        }
      }
      clusters.push(comp.sort());
    }
    return clusters;
  }

  public async rebuildCommunities(tenantId: string): Promise<CommunitySummary[]> {
    const clusters = this.clusterEntities(tenantId);
    const tenantChunks = this.entityChunks.get(tenantId) ?? new Map<string, Chunk[]>();
    const summaries: CommunitySummary[] = [];

    let idx = 0;
    for (const entities of clusters) {
      idx += 1;
      const memberChunks = new Map<string, Chunk>();
      for (const ent of entities) {
        for (const ch of tenantChunks.get(ent) ?? []) {
          memberChunks.set(ch.chunk_id, ch);
        }
      }
      if (memberChunks.size === 0) {
        continue;
      }
      const chunkList = [...memberChunks.values()];
      // Fail-closed community ACL: intersection of authorized role sets when non-empty, else {"admin"}
      let commonRoles: Set<string> | null = null;
      for (const ch of chunkList) {
        if (commonRoles === null) {
          commonRoles = new Set(ch.acl_roles);
        } else {
          for (const r of [...commonRoles]) {
            if (!ch.acl_roles.has(r)) {
              commonRoles.delete(r);
            }
          }
        }
      }
      const effectiveRoles: ReadonlySet<string> =
        commonRoles && commonRoles.size > 0 ? commonRoles : new Set(["admin"]);

      const snippets = chunkList.slice(0, 5).map((c) => c.content.slice(0, 240));
      let summaryText: string;
      if (this.llmSummarizer) {
        summaryText = await this.llmSummarizer(entities, snippets);
      } else {
        summaryText =
          `Community #${idx} (${entities.slice(0, 6).join(", ")}): ` +
          snippets
            .slice(0, 3)
            .map((s) => s.replaceAll("\n", " ").slice(0, 120))
            .join(" | ");
      }
      summaries.push(
        Object.freeze({
          community_id: `comm_${tenantId}_${String(idx).padStart(3, "0")}`,
          tenant_id: tenantId,
          entities: Object.freeze([...entities]),
          doc_ids: Object.freeze([...new Set(chunkList.map((c) => c.doc_id))].sort()),
          acl_roles: effectiveRoles,
          summary: summaryText,
          member_chunk_ids: Object.freeze([...memberChunks.keys()].sort()),
        }),
      );
    }

    this.communities.set(tenantId, summaries);
    return [...summaries];
  }

  public async globalSearch(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<CommunitySummary[]> {
    const topK = options.topK ?? 4;
    const qEnts = extractDomainEntities(query, this.extraPatterns);
    const qLower = query.toLowerCase();
    const qWords = qLower.match(/[\p{L}\p{N}_]{2,}/gu) ?? [];
    const scored: Array<[number, CommunitySummary]> = [];

    for (const comm of this.communities.get(ctx.tenant_id) ?? []) {
      if (!ctx.canAccessRoles(comm.acl_roles)) {
        continue;
      }
      let entHits = 0;
      for (const e of comm.entities) {
        if (qEnts.has(e) || qLower.includes(e.toLowerCase())) {
          entHits += 1;
        }
      }
      const sumLower = comm.summary.toLowerCase();
      let wordHits = 0;
      for (const tok of qWords) {
        if (sumLower.includes(tok)) {
          wordHits += 1;
        }
      }
      const score = entHits * 2.0 + wordHits * 0.4;
      if (score > 0 || qEnts.size === 0) {
        scored.push([score > 0 ? score : 0.1, comm]);
      }
    }

    scored.sort((a, b) => b[0] - a[0]);
    return scored.slice(0, topK).map(([, c]) => c);
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 6;
    const seedEntities = extractDomainEntities(query, this.extraPatterns);
    if (seedEntities.size === 0) {
      return [];
    }

    const docsMap = this.docIndex.get(ctx.tenant_id);
    const tenantChunks = this.entityChunks.get(ctx.tenant_id);
    if (!docsMap || !tenantChunks) {
      return [];
    }

    // Build ACL-filtered neighbor edges ONLY from chunks authorized for this caller
    // so restricted documents can NEVER bridge public entities via cross-ACL edges.
    const allowedEdges = new Map<string, Map<string, number>>();
    for (const entries of docsMap.values()) {
      for (const { chunk, entities } of entries) {
        if (chunk.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(chunk.acl_roles)) {
          continue;
        }
        for (let i = 0; i < entities.length; i += 1) {
          const a = entities[i]!;
          let aMap = allowedEdges.get(a);
          if (!aMap) {
            aMap = new Map();
            allowedEdges.set(a, aMap);
          }
          for (let j = i + 1; j < entities.length; j += 1) {
            const b = entities[j]!;
            let bMap = allowedEdges.get(b);
            if (!bMap) {
              bMap = new Map();
              allowedEdges.set(b, bMap);
            }
            aMap.set(b, (aMap.get(b) ?? 0) + 1);
            bMap.set(a, (bMap.get(a) ?? 0) + 1);
          }
        }
      }
    }

    const entityWeights = new Map<string, number>();
    for (const ent of seedEntities) {
      entityWeights.set(ent, Math.max(entityWeights.get(ent) ?? 0.0, 1.0));
      const nbrs = allowedEdges.get(ent);
      if (nbrs) {
        for (const [neighbor, coCount] of nbrs.entries()) {
          const hopScore = Math.min(0.65, 0.4 + 0.05 * coCount);
          entityWeights.set(neighbor, Math.max(entityWeights.get(neighbor) ?? 0.0, hopScore));
        }
      }
    }

    const chunkScores = new Map<string, number>();
    const chunkById = new Map<string, Chunk>();

    for (const [ent, weight] of entityWeights.entries()) {
      for (const ch of tenantChunks.get(ent) ?? []) {
        if (ch.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(ch.acl_roles)) {
          continue;
        }
        chunkScores.set(ch.chunk_id, (chunkScores.get(ch.chunk_id) ?? 0.0) + weight);
        chunkById.set(ch.chunk_id, ch);
      }
    }

    if (chunkScores.size === 0) {
      return [];
    }

    const maxScore = Math.max(...chunkScores.values()) || 1.0;
    const results: RetrievedEvidence[] = [];
    for (const [cid, raw] of chunkScores.entries()) {
      const chunk = chunkById.get(cid)!;
      results.push(
        createRetrievedEvidence({
          chunk,
          score: Number((raw / maxScore).toFixed(6)),
          source_engine: this.engine_name,
        }),
      );
    }
    results.sort((a, b) => b.score - a.score);
    return results.slice(0, topK);
  }
}
