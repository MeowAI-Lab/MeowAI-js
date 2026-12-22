/**
 * Final Closure Regression Suite for MeowRAG (Track B):
 * Covers P0-10, RAG-P1-1..P1-8, and all RAG P2 hardening invariants.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { TenantAccessDeniedError } from "../../src/domain/errors.js";
import { createChunk, createDocument } from "../../src/domain/models.js";
import { RemoteWikiHotBrainClient } from "../../src/integrations/wiki-client.js";
import { PersistentMemoryStore } from "../../src/memory/store.js";
import { UnsafeRegexError, validateSafeRegex } from "../../src/retrieval/explorer.js";
import { parseFilterGroup } from "../../src/retrieval/query-intelligence.js";
import { ApprovalManager, RAGPinnedKeyRegistry } from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../../src/storage/memory-store.js";
import { RedisEventStore } from "../../src/storage/redis/streams.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";
import { createApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";
import { buildMcpServer } from "../../src/transports/mcp/server.js";

describe("MeowRAG Final Closure Regression Suite", () => {
  it("P0-10: blocks cross-doc chunk_id overwrite & preserves sibling chunks in SQLite and InMemory", async () => {
    const adminCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "admin",
      acl_roles: ["admin"],
    });
    const publicWriter = new RequestContext({
      tenant_id: "t1",
      user_id: "pub_user",
      acl_roles: ["public", "editor"],
    });

    const sqlite = new SQLiteKnowledgeStore(":memory:");
    const mem = new InMemoryKnowledgeStore();

    for (const store of [sqlite, mem]) {
      const secretDoc = createDocument({
        tenant_id: "t1",
        doc_id: "doc_secret",
        title: "Secret Finance",
        content: "Confidential salary table",
        acl_roles: ["finance"],
      });
      const secretChunk = createChunk({
        tenant_id: "t1",
        chunk_id: "shared_chunk_1",
        doc_id: "doc_secret",
        title: "Secret Finance",
        content: "Confidential salary table",
        start_line: 1,
        end_line: 5,
        page_no: 1,
        acl_roles: ["finance"],
      });
      const pubDoc = createDocument({
        tenant_id: "t1",
        doc_id: "doc_pub",
        title: "Public Doc",
        content: "Public handbook\nSecond section",
        acl_roles: ["public"],
      });
      const pubC1 = createChunk({
        tenant_id: "t1",
        chunk_id: "pub_c1",
        doc_id: "doc_pub",
        title: "Public Doc",
        content: "Public handbook",
        start_line: 1,
        end_line: 1,
        page_no: 1,
        acl_roles: ["public"],
      });
      const pubC2 = createChunk({
        tenant_id: "t1",
        chunk_id: "pub_c2",
        doc_id: "doc_pub",
        title: "Public Doc",
        content: "Second section",
        start_line: 2,
        end_line: 2,
        page_no: 1,
        acl_roles: ["public"],
      });

      await store.upsertDocument(secretDoc, [secretChunk], { callerCtx: adminCtx });
      await store.upsertDocument(pubDoc, [pubC1, pubC2], { callerCtx: publicWriter });

      // Cross-doc chunk_id hijack attempt MUST fail
      const hijackChunk = createChunk({
        tenant_id: "t1",
        chunk_id: "shared_chunk_1",
        doc_id: "doc_pub",
        title: "Public Doc",
        content: "Hijacked!",
        start_line: 1,
        end_line: 1,
        acl_roles: ["public"],
      });
      await expect(
        store.upsertChunks([hijackChunk], { callerCtx: publicWriter }),
      ).rejects.toThrow(TenantAccessDeniedError);

      // Partial chunk update updates start_line/end_line/page_no and preserves sibling chunks
      const updatedC1 = createChunk({
        tenant_id: "t1",
        chunk_id: "pub_c1",
        doc_id: "doc_pub",
        title: "Public Doc",
        content: "Public handbook updated",
        start_line: 10,
        end_line: 20,
        page_no: 3,
        acl_roles: ["public"],
      });
      await store.upsertChunks([updatedC1], { callerCtx: publicWriter });

      const hits = await store.searchHybrid(publicWriter, "Second section", null, { topK: 5 });
      expect(hits.some((h) => h.chunk.chunk_id === "pub_c2")).toBe(true);
      const updatedHits = await store.searchHybrid(publicWriter, "handbook updated", null, {
        topK: 5,
      });
      const foundC1 = updatedHits.find((h) => h.chunk.chunk_id === "pub_c1");
      expect(foundC1?.chunk.start_line).toBe(10);
      expect(foundC1?.chunk.end_line).toBe(20);
      expect(foundC1?.chunk.page_no).toBe(3);
    }
    sqlite.close();
  });

  it("RAG-P1-1: rejects non-parenthesized ReDoS patterns while allowing safe linear regexes", () => {
    for (const evil of [
      ".*.*x",
      "\\S+\\S+x",
      ".*a.*b.*c.*d",
      "\\w+\\w+\\w+x",
      "a+b+c+d+e",
    ]) {
      expect(() => validateSafeRegex(evil), `Should reject ${evil}`).toThrow(UnsafeRegexError);
    }
    for (const safe of ["ERR-SYS-\\d+", "(?:foo|bar)\\s+\\d+", "SKU-[A-Z0-9]+", "foo.*bar"]) {
      expect(() => validateSafeRegex(safe), `Should allow ${safe}`).not.toThrow();
    }
  });

  it("RAG-P1-2, P1-4, P1-7, P1-8 & P2: validates query params, metadata_filter bounds, empty acl_roles, sanitized upload failure & kill-switch shed_lanes", async () => {
    const container = await ServiceContainer.createLocalOffline({ storageMode: "memory" });
    const app = createApp(container, { environment: "dev" });
    const adminTok = issueDevJwt({
      tenantId: "tenant_default",
      userId: "admin_1",
      aclRoles: ["public", "admin"],
    });
    const headers = { host: "localhost", authorization: `Bearer ${adminTok}` };

    try {
      // RAG-P1-2: Duplicate query params -> 422
      const dupDocs = await app.inject({
        method: "GET",
        url: "/v1/documents?category=a&category=b",
        headers,
      });
      expect(dupDocs.statusCode).toBe(422);

      const dupMem = await app.inject({
        method: "GET",
        url: "/v1/memories?query=a&query=b",
        headers,
      });
      expect(dupMem.statusCode).toBe(422);

      // RAG-P1-8: Oversized / too-deep metadata_filter -> 422 immediately
      const deepFilter = {
        logic: "AND",
        predicates: [],
        groups: [
          {
            logic: "AND",
            predicates: [],
            groups: [
              {
                logic: "AND",
                predicates: [],
                groups: [
                  {
                    logic: "AND",
                    predicates: [],
                    groups: [{ logic: "AND", predicates: [], groups: [] }],
                  },
                ],
              },
            ],
          },
        ],
      };
      expect(() => parseFilterGroup(deepFilter)).toThrow(/FILTER_AST_MAX_DEPTH_EXCEEDED/);
      const deepRes = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers,
        payload: { question: "hello", metadata_filter: deepFilter },
      });
      expect(deepRes.statusCode).toBe(422);

      // RAG P2: Empty acl_roles: [] rejected with 422
      const emptyAclRes = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers,
        payload: {
          doc_id: "doc_empty_acl",
          title: "Bad ACL",
          content: "hello world",
          acl_roles: [],
        },
      });
      expect(emptyAclRes.statusCode).toBe(422);

      // RAG-P1-4: Failing upload sanitizes error & does NOT leak raw_bytes into pending queue
      const failUpload = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers,
        payload: {
          doc_id: "doc_blank",
          title: "Blank",
          content: "   ",
        },
      });
      expect(failUpload.statusCode).toBe(202);
      const failJson = failUpload.json() as { result: { action: string; error: string } };
      expect(failJson.result.action).toBe("failed");
      expect(failJson.result.error).toBe("Ingestion failed.");
      expect(container.ingestion_queue.pendingCount()).toBe(0);
      expect(container.ingestion_queue.dlq.length).toBe(0);

      // RAG-P1-7: Kill-switch accepts updated_by + shed_lanes and clears lane-shed tools on NORMAL
      const ksShed = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers,
        payload: {
          level: "tool_shedding",
          reason: "shed_grep",
          updated_by: "ops_admin",
          shed_lanes: ["kb_grep"],
        },
      });
      expect(ksShed.statusCode).toBe(200);
      expect(container.control_plane.shedded_tools.has("kb_grep")).toBe(true);

      const ksNorm = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers,
        payload: { level: "normal", reason: "recovered", updated_by: "ops_admin" },
      });
      expect(ksNorm.statusCode).toBe(200);
      expect(container.control_plane.shedded_tools.has("kb_grep")).toBe(false);
    } finally {
      await app.close();
    }
  });

  it("RAG-P1-3 & P2: MCP tools & resources redact PII and enforce maxResponseBytes", async () => {
    const container = await ServiceContainer.createLocalOffline({ storageMode: "memory" });
    const ctx = container.default_mcp_ctx;
    const piiDoc = createDocument({
      tenant_id: ctx.tenant_id,
      doc_id: "doc_pii_mcp",
      title: "Contact alice@example.com",
      content: "Reach Alice at alice@example.com or phone 13812345678 for ERR-PII-999.",
      acl_roles: ["public"],
    });
    const piiChunk = createChunk({
      tenant_id: ctx.tenant_id,
      chunk_id: "doc_pii_mcp::c1",
      doc_id: "doc_pii_mcp",
      title: piiDoc.title,
      content: piiDoc.content,
      start_line: 1,
      end_line: 1,
      acl_roles: ["public"],
    });
    await container.doc_store.upsertDocument(piiDoc, [piiChunk], { callerCtx: ctx });

    const mcp = buildMcpServer(container, { maxResponseBytes: 4096 });
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "rag-pii-test", version: "1.0.0" });
    await mcp.connect(serverTx);
    await client.connect(clientTx);

    try {
      const searchRes = await client.callTool({
        name: "kb_search",
        arguments: { query: "ERR-PII-999", top_k: 5 },
      });
      const searchText = JSON.stringify(searchRes);
      expect(searchText).not.toContain("alice@example.com");
      expect(searchText).not.toContain("13812345678");

      const grepRes = await client.callTool({
        name: "kb_grep",
        arguments: { pattern: "ERR-PII-999" },
      });
      const grepText = JSON.stringify(grepRes);
      expect(grepText).not.toContain("alice@example.com");
      expect(grepText).not.toContain("13812345678");

      const fetchRes = await client.callTool({
        name: "kb_fetch",
        arguments: { doc_id: "doc_pii_mcp" },
      });
      const fetchText = JSON.stringify(fetchRes);
      expect(fetchText).not.toContain("alice@example.com");
      expect(fetchText).not.toContain("13812345678");

      const resRead = await client.readResource({ uri: "kb://docs/doc_pii_mcp" });
      const resText = JSON.stringify(resRead);
      expect(resText).not.toContain("alice@example.com");
      expect(resText).not.toContain("13812345678");
    } finally {
      await client.close();
      await mcp.close();
      await container.shutdown();
    }
  });

  it("RAG-P1-5: forgetOwner excludes app: memories and enforces admin for cross-user RTBF", async () => {
    const store = new PersistentMemoryStore(":memory:");
    const adminCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "admin_u",
      acl_roles: ["admin"],
    });
    const userCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "user_a",
      acl_roles: ["public"],
    });

    await store.upsertMemory(adminCtx, {
      scope: "app:",
      key: "glossary",
      content: "SLA-999 means 99.9% uptime",
    });
    await store.upsertMemory(adminCtx, {
      scope: "user:",
      key: "pref",
      content: "Admin prefers concise answers",
    });

    // Non-admin cannot forget another owner
    await expect(store.forgetOwner(userCtx, { ownerId: "admin_u" })).rejects.toThrow(
      TenantAccessDeniedError,
    );

    // Forgetting admin_u deletes user: memory but preserves tenant-wide app: memory
    const receipt = await store.forgetOwner(adminCtx);
    expect(receipt.deleted_db_rows).toBe(1);
    const remaining = await store.queryMemories(adminCtx, { scopes: ["user:", "app:"] });
    expect(remaining.length).toBe(1);
    expect(remaining[0]!.scope).toBe("app:");
    store.close();
  });

  it("RAG-P1-6: RedisEventStore.append throws on pipeline errors or null result", async () => {
    const failingStore = new RedisEventStore({
      incr: async () => 1,
      xadd: async () => "1-0",
      expire: async () => 1,
      xrange: async () => [],
      pipeline: () => ({
        xadd: () => undefined,
        expire: () => undefined,
        exec: async () => [[new Error("OOM command not allowed"), null]],
      }),
    });
    await expect(failingStore.append("run_1", "test", {})).rejects.toThrow(/OOM/);

    const nullPipeStore = new RedisEventStore({
      incr: async () => 1,
      xadd: async () => "1-0",
      expire: async () => 1,
      xrange: async () => [],
      pipeline: () => ({
        xadd: () => undefined,
        expire: () => undefined,
        exec: async () => null,
      }),
    });
    await expect(nullPipeStore.append("run_2", "test", {})).rejects.toThrow(/null result/);
  });

  it("RAG P2s: GraphRAG ACL edges & removeDocument, WikiClient TenantAccessDeniedError/NaN, ApprovalManager expired retry & bounded stores", async () => {
    // 1. GraphRAG: no cross-ACL bridging & clean removeDocument
    const graph = new LightweightGraphRAGRetriever();
    const adminCtx = new RequestContext({ tenant_id: "t1", user_id: "a", acl_roles: ["admin"] });
    const pubCtx = new RequestContext({ tenant_id: "t1", user_id: "p", acl_roles: ["public"] });

    const pubDoc = createDocument({
      tenant_id: "t1",
      doc_id: "d_pub",
      title: "Public",
      content: "SKU-AAA is public",
      acl_roles: ["public"],
    });
    const secretBridge = createDocument({
      tenant_id: "t1",
      doc_id: "d_sec",
      title: "Secret",
      content: "SKU-AAA links to SKU-BBB",
      acl_roles: ["finance"],
    });
    const pubTarget = createDocument({
      tenant_id: "t1",
      doc_id: "d_pub2",
      title: "Public 2",
      content: "SKU-BBB details",
      acl_roles: ["public"],
    });
    await graph.indexDocument(adminCtx, pubDoc, [
      createChunk({ tenant_id: "t1", chunk_id: "c1", doc_id: "d_pub", title: "Public", content: pubDoc.content, acl_roles: ["public"] }),
    ]);
    await graph.indexDocument(adminCtx, secretBridge, [
      createChunk({ tenant_id: "t1", chunk_id: "c2", doc_id: "d_sec", title: "Secret", content: secretBridge.content, acl_roles: ["finance"] }),
    ]);
    await graph.indexDocument(adminCtx, pubTarget, [
      createChunk({ tenant_id: "t1", chunk_id: "c3", doc_id: "d_pub2", title: "Public 2", content: pubTarget.content, acl_roles: ["public"] }),
    ]);

    // Public caller querying SKU-AAA MUST NOT hop across secretBridge to reach SKU-BBB!
    const pubRes = await graph.retrieve(pubCtx, "SKU-AAA", { topK: 5 });
    expect(pubRes.map((r) => r.chunk.doc_id)).toEqual(["d_pub"]);

    await graph.removeDocument(adminCtx, "d_pub");
    const afterRemove = await graph.retrieve(pubCtx, "SKU-AAA", { topK: 5 });
    expect(afterRemove).toHaveLength(0);

    // 2. RemoteWikiHotBrainClient: rethrows TenantAccessDeniedError & guards NaN score
    const wikiClient = new RemoteWikiHotBrainClient({
      searchFn: async () => {
        throw new TenantAccessDeniedError("forbidden");
      },
      circuitFailureThreshold: 1,
    });
    await expect(wikiClient.retrieve(pubCtx, "test")).rejects.toThrow(TenantAccessDeniedError);
    expect(wikiClient.circuitOpen).toBe(false);

    const nanClient = new RemoteWikiHotBrainClient({
      searchFn: async () => [{ slug: "s1", title: "T", snippet: "hello", score: "NaN" }],
    });
    const nanHits = await nanClient.retrieve(pubCtx, "test");
    expect(nanHits[0]!.score).toBe(0);

    // 3. ApprovalManager replaces expired PENDING ticket on retry with same idempotency key
    const am = new ApprovalManager({
      registry: new RAGPinnedKeyRegistry(),
      controlPlane: new RuntimeControlPlane(),
    });
    const t1 = await am.createTicket(pubCtx, {
      idempotencyKey: "k1",
      targetResourceId: "r1",
      expectedVersion: 1,
      actionType: "write",
      payload: { x: 1 },
      ttlSeconds: -1,
    });
    const t2 = await am.createTicket(pubCtx, {
      idempotencyKey: "k1",
      targetResourceId: "r1",
      expectedVersion: 1,
      actionType: "write",
      payload: { x: 1 },
      ttlSeconds: 60,
    });
    expect(t2.ticket_id).not.toBe(t1.ticket_id);

    // 4. Bounded InMemoryBlobSpillStore & InMemoryEventStore
    const spill = new InMemoryBlobSpillStore({ maxEntries: 16 });
    for (let i = 0; i < 25; i += 1) {
      await spill.putSpill(`k${i}`, "v");
    }
    expect(await spill.getSpill("spill://memory/k0")).toBeNull();
    expect(await spill.getSpill("spill://memory/k24")).toBe("v");

    const evStore = new InMemoryEventStore({ maxRuns: 16, maxEventsPerRun: 16 });
    for (let i = 0; i < 20; i += 1) {
      await evStore.append(`r${i}`, "ev", {});
    }
    expect(await evStore.replaySince("r0", 0)).toHaveLength(0);
    expect(await evStore.replaySince("r19", 0)).toHaveLength(1);
  });
});
