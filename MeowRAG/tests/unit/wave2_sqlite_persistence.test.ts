/**
 * Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowRAG.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { QueryRequestSchema, createDocument } from "../../src/domain/models.js";
import { ServiceContainer, createSessionTurn } from "../../src/transports/container.js";

describe("Wave 2 SQLite WAL Persistence", () => {
  it("survives full ServiceContainer restart for documents, chunks, events, and sessions", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-persist-"));
    const dbFile = path.join(tmpDir, "rag_state", "meowrag.db");
    const ctx = new RequestContext({
      tenant_id: "tenant_persist",
      user_id: "user_a",
      acl_roles: ["public", "ops"],
    });

    try {
      const c1 = await ServiceContainer.createLocalOffline({
        storageMode: "sqlite",
        sqlitePath: dbFile,
        initialDocuments: [
          createDocument({
            doc_id: "doc_persist_1",
            tenant_id: "tenant_persist",
            title: "Backup Policy",
            category: "ops",
            content: "# Backup Policy\nRPO is 15 minutes and RTO is 60 minutes.",
            acl_roles: ["ops"],
          }),
        ],
      });
      const resp1 = await c1.executeQuery(
        ctx,
        QueryRequestSchema.parse({ question: "What is the RPO?", top_k: 3 }),
      );
      c1.sessions.appendTurn(
        ctx,
        "sess_persist_1",
        createSessionTurn({
          question: "What is the RPO?",
          answer: resp1.answer,
          run_id: resp1.run_id,
        }),
      );
      await c1.shutdown();

      const c2 = await ServiceContainer.createLocalOffline({
        storageMode: "sqlite",
        sqlitePath: dbFile,
      });
      try {
        const doc = await c2.doc_store.getDocument(ctx, "doc_persist_1");
        expect(doc).not.toBeNull();
        expect(doc!.title).toBe("Backup Policy");

        const replayed = await c2.event_store.replaySince(resp1.run_id, 0);
        expect(replayed.length).toBeGreaterThanOrEqual(1);

        const sess = c2.sessions.getSession(ctx, "sess_persist_1");
        expect(sess).not.toBeNull();
        expect(sess!.turns).toHaveLength(1);
        expect(sess!.turns[0]!.run_id).toBe(resp1.run_id);

        const [qvec] = await c2.embedding.embed(["RPO"], { role: "query" });
        const hits = await c2.vector_index.searchHybrid(ctx, "RPO", qvec ?? null, { topK: 3 });
        expect(hits.length).toBeGreaterThanOrEqual(1);
        expect(hits[0]!.chunk.content.startsWith("[上下文路径:")).toBe(false);
        expect(hits[0]!.chunk.index_text.startsWith("[上下文路径:")).toBe(true);
      } finally {
        await c2.shutdown();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
