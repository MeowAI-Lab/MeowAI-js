/**
 * Phase 5 + D3 tests: Optional RAG plugins & decoupled RemoteWikiHotBrainClient contract.
 */

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { QueryRequestSchema } from "../../src/domain/models.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import { RemoteWikiHotBrainClient } from "../../src/integrations/wiki-client.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import { PageIndexTreeRetriever } from "../../src/storage/adapters/page-index.js";
import { ServiceContainer } from "../../src/transports/container.js";
import {
  DEFAULT_TENANT_ID,
  SAMPLE_SKU_CATALOG,
  buildMinimalSampleDocuments,
} from "../fixtures.js";

describe("Phase 5 Optional Plugins & RemoteWikiHotBrainClient", () => {
  it("preserves WeKnora pre_boost_score refusal invariant and degrades safely when Wiki is down", async () => {
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "eng_1",
      acl_roles: ["public", "engineer", "support"],
    });

    const promotedPayloads: Array<Record<string, unknown>> = [];
    const client = new RemoteWikiHotBrainClient({
      searchFn: async () => [
        {
          slug: "entities/err-sys-402",
          version: 3,
          title: "ERR-SYS-402 排查卡片",
          type: "entity",
          score: 0.8,
          snippet: "ERR-SYS-402 表示上游服务探针超时或熔断触发，请检查健康检查返回码 HTTP 200。",
          line_count: 24,
        },
        {
          slug: "concepts/weak-match",
          version: 1,
          title: "低相关候选",
          type: "concept",
          score: 0.4,
          snippet: "边缘弱相关页面",
          line_count: 10,
        },
      ],
      proposeFn: async (_ctx, payload) => {
        promotedPayloads.push(payload);
        return { promoted: true, proposal_id: "prop_remote_1" };
      },
      boostMultiplier: 1.15,
    });

    const hits = await client.retrieve(ctx, "ERR-SYS-402", { topK: 4 });
    expect(hits).toHaveLength(2);

    expect(hits[0]!.score).toBeCloseTo(0.92, 4);
    expect(hits[0]!.chunk.metadata["pre_boost_score"]).toBeCloseTo(0.8, 4);
    expect(RemoteWikiHotBrainClient.passesRefusalFloor(hits[0]!, { minThreshold: 0.45 })).toBe(true);

    // Boosted (0.46) >= 0.45, yet pre_boost_score (0.40) < 0.45 -> MUST FAIL!
    expect(hits[1]!.score).toBeCloseTo(0.46, 4);
    expect(hits[1]!.chunk.metadata["pre_boost_score"]).toBeCloseTo(0.4, 4);
    expect(RemoteWikiHotBrainClient.passesRefusalFloor(hits[1]!, { minThreshold: 0.45 })).toBe(
      false,
    );

    const promo = await client.promoteRagEvidenceToWiki(ctx, {
      title: "ERR-SYS-402 综合排查纪要",
      bodyMarkdown: "综合来自工单与手册的排查步骤",
      sourceRefs: [{ doc_id: "doc_troubleshooting_codes" }],
    });
    expect(promo["promoted"]).toBe(true);
    expect(promotedPayloads).toHaveLength(1);
    expect(promotedPayloads[0]!["taint_level"]).toBe("rag_verified");

    const degradedClient = new RemoteWikiHotBrainClient({
      searchFn: async () => {
        throw new Error("MeowWiki :8020 unreachable");
      },
    });
    const emptyHits = await degradedClient.retrieve(ctx, "ERR-SYS-402", { topK: 4 });
    expect(emptyHits).toEqual([]);
    expect(degradedClient.degraded_calls).toBe(1);
  });

  it("enforces ACL isolation in GraphRAG and vectorless PageIndex Tree retrievers", async () => {
    const graph = new LightweightGraphRAGRetriever();
    const tree = new PageIndexTreeRetriever();

    for (const doc of buildMinimalSampleDocuments()) {
      const seederCtx = new RequestContext({
        tenant_id: doc.tenant_id,
        user_id: "seeder",
        acl_roles: [...doc.acl_roles, "public"],
      });
      const chunks = chunkMarkdownDocument(doc);
      await graph.indexDocument(seederCtx, doc, chunks);
      await tree.indexDocument(seederCtx, doc, chunks);
    }

    const pubCtx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "pub_user",
      acl_roles: ["public", "support"],
    });

    const graphHits = await graph.retrieve(pubCtx, "ERR-SYS-402 PROTO-2 质保与排查", { topK: 6 });
    const hitDocs = new Set(graphHits.map((e) => e.chunk.doc_id));
    expect(hitDocs.has("doc_troubleshooting_codes")).toBe(true);
    expect(
      hitDocs.has("doc_sensors_control_spec") || hitDocs.has("doc_warranty_aftersales"),
    ).toBe(true);
    expect(hitDocs.has("doc_internal_pricing_confidential")).toBe(false);
    expect(hitDocs.has("doc_tenant_b_secret")).toBe(false);

    const treeHits = await tree.retrieve(pubCtx, "地下设备间边缘自动休眠节点 ITEM-300 IP65", {
      topK: 4,
    });
    expect(treeHits.length).toBeGreaterThanOrEqual(1);
    expect(treeHits[0]!.chunk.doc_id).toBe("doc_hardware_modules_spec");
    expect(
      treeHits.every(
        (e) =>
          e.chunk.doc_id !== "doc_internal_pricing_confidential" &&
          e.chunk.doc_id !== "doc_tenant_b_secret",
      ),
    ).toBe(true);
  });

  it("runs decoupled MeowRAG end-to-end with failing external Wiki fallback", async () => {
    const remoteClient = new RemoteWikiHotBrainClient({
      searchFn: async () => {
        throw new Error("External MeowWiki timed out");
      },
    });
    const container = await ServiceContainer.createLocalOffline({
      initialDocuments: buildMinimalSampleDocuments(),
      initialSkuRows: SAMPLE_SKU_CATALOG,
      storageMode: "memory",
      auxRetriever: "wiki_hot_brain",
      remoteWikiClient: remoteClient,
    });

    try {
      expect(container.plugins.wiki_compiler).toBeNull();
      expect(container.plugins.graph_or_tree_retriever).not.toBeNull();
      expect(container.plugins.heavy_document_parser).not.toBeNull();
      expect(container.plugins.sql_track).not.toBeNull();

      const ctx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "eng_all",
        acl_roles: ["public", "engineer", "support"],
      });

      const resp = await container.executeQuery(
        ctx,
        QueryRequestSchema.parse({
          question: "园区机房和地下设备间节能改造建议选用哪些硬件模块和雷达感应方案？",
        }),
      );
      expect(resp.refused).toBe(false);
      expect(resp.citations.length).toBeGreaterThanOrEqual(1);
      expect(remoteClient.degraded_calls).toBeGreaterThanOrEqual(1);
    } finally {
      await container.shutdown();
    }
  });
});
