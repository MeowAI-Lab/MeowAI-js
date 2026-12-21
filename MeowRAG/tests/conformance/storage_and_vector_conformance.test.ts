/**
 * Conformance Suites 1 & 2: Storage & VectorIndex Anti-Lock-in Contracts.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { createChunk, createDocument } from "../../src/domain/models.js";
import type { BlobSpillStore, EventStore } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { LocalFileBlobSpillStore } from "../../src/storage/blob/local-blob.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../../src/storage/memory-store.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";
import { DEFAULT_TENANT_ID, seedMinimalSampleKb } from "../fixtures.js";

describe.each(["memory", "sqlite"] as const)(
  "Conformance: Storage & VectorIndex (%s)",
  (backend) => {
    it("enforces tenant/ACL pre-filtering, hybrid search, outline, cursor, NaN guard, and atomic delete", async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-conf-"));
      const store =
        backend === "memory"
          ? new InMemoryKnowledgeStore()
          : new SQLiteKnowledgeStore(path.join(tmpDir, "meowrag_conformance.db"));

      try {
        const embedding = new MockEmbeddingProvider();
        const count = await seedMinimalSampleKb({
          docStore: store,
          vectorIndex: store,
          embedding,
        });
        expect(count).toBeGreaterThanOrEqual(15);

        const pubCtx = new RequestContext({
          tenant_id: DEFAULT_TENANT_ID,
          user_id: "u_pub",
          acl_roles: ["public"],
        });
        const finCtx = new RequestContext({
          tenant_id: DEFAULT_TENANT_ID,
          user_id: "u_fin",
          acl_roles: ["finance"],
        });
        const otherCtx = new RequestContext({
          tenant_id: "tenant_partner_b",
          user_id: "u_b",
          acl_roles: ["public"],
        });

        expect(await store.getDocument(pubCtx, "doc_internal_pricing_confidential")).toBeNull();
        expect(await store.getDocument(pubCtx, "doc_tenant_b_secret")).toBeNull();
        expect(await store.getDocument(finCtx, "doc_internal_pricing_confidential")).not.toBeNull();
        expect((await store.listDocuments(otherCtx)).map((d) => d.doc_id)).toEqual([
          "doc_tenant_b_secret",
        ]);

        const [qVec] = await embedding.embed(["ITEM-100 PROTO-2 调节"], { role: "query" });
        const hits = await store.searchHybrid(pubCtx, "ITEM-100 PROTO-2", qVec ?? null, {
          topK: 5,
          category: "product_spec",
        });
        expect(hits.length).toBeGreaterThanOrEqual(1);
        expect(hits.every((h) => h.chunk.doc_id === "doc_hardware_modules_spec")).toBe(true);

        const outline = await store.getOutline(pubCtx, "doc_hardware_modules_spec");
        expect(outline.length).toBeGreaterThanOrEqual(3);
        const [page1, cursor] = await store.readSection(pubCtx, "doc_hardware_modules_spec", {
          startLine: 1,
          maxBytes: 180,
        });
        expect(page1.startsWith("1: # ")).toBe(true);
        expect(cursor).not.toBeNull();
        expect(Buffer.byteLength(page1, "utf8")).toBeLessThanOrEqual(180);

        const badDoc = createDocument({
          doc_id: "doc_nan",
          tenant_id: DEFAULT_TENANT_ID,
          title: "Bad",
          content: "test",
        });
        const badChunk = createChunk({
          chunk_id: "doc_nan::c001",
          doc_id: "doc_nan",
          tenant_id: DEFAULT_TENANT_ID,
          content: "test",
          embedding: new Array<number>(64).fill(Number.NaN),
        });
        await expect(store.upsertDocument(badDoc, [badChunk])).rejects.toThrow(/Non-finite/);
        expect(await store.getDocument(pubCtx, "doc_nan")).toBeNull();

        expect(await store.deleteDocument(pubCtx, "doc_hardware_modules_spec")).toBe(true);
        expect(await store.getDocument(pubCtx, "doc_hardware_modules_spec")).toBeNull();
      } finally {
        if (store instanceof SQLiteKnowledgeStore) {
          store.close();
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  },
);

describe("Conformance: SpillStore & EventStore", () => {
  it("validates spill put/get, path traversal block, and event monotonic replay", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-spill-"));
    try {
      const spillStores: BlobSpillStore[] = [
        new InMemoryBlobSpillStore(),
        new LocalFileBlobSpillStore(path.join(tmpDir, "spills")),
      ];
      for (const store of spillStores) {
        const uri = await store.putSpill("sample_01.txt", "租户测试落盘内容", { ttlSeconds: 60 });
        expect(await store.getSpill(uri)).toBe("租户测试落盘内容");
      }

      const localSpill = new LocalFileBlobSpillStore(path.join(tmpDir, "spills_sec"));
      await expect(localSpill.putSpill("../escape.txt", "boom")).rejects.toThrow(/Unsafe/);

      const sqliteEvents = new SQLiteKnowledgeStore(path.join(tmpDir, "events.db"));
      try {
        const eventStores: EventStore[] = [new InMemoryEventStore(), sqliteEvents];
        for (const es of eventStores) {
          const e1 = await es.append("run_1", "started", { k: 1 });
          const e2 = await es.append("run_1", "tool_call", { tool: "kb_search" });
          const e3 = await es.append("run_1", "completed", { ok: true });
          expect([e1.seq, e2.seq, e3.seq]).toEqual([1, 2, 3]);
          const replayed = await es.replaySince("run_1", 1);
          expect(replayed.map((e) => e.seq)).toEqual([2, 3]);
        }
      } finally {
        sqliteEvents.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
