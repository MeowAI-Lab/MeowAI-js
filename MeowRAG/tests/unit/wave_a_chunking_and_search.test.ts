/**
 * Wave A unit tests for MeowRAG: A-02 recursive CJK chunker + A-03 CJK FTS5 lexical recall.
 */

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { createDocument } from "../../src/domain/models.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";

function makeDoc(content: string, options: { docId?: string; title?: string } = {}) {
  return createDocument({
    tenant_id: "tenant_a",
    doc_id: options.docId ?? "doc_1",
    title: options.title ?? "测试手册",
    category: "policy",
    content,
    acl_roles: ["public"],
  });
}

describe("Wave A Chunker & CJK FTS5 Lexical Search", () => {
  it("recursively splits long CJK text, preserves code fences, and repeats Markdown table headers", () => {
    const cjkDoc = makeDoc("测".repeat(2000), { docId: "cjk_long" });
    const cjkChunks = chunkMarkdownDocument(cjkDoc, { maxChars: 420, overlapTokens: 20 });
    expect(cjkChunks.length).toBeGreaterThanOrEqual(5);
    expect(cjkChunks.every((c) => c.content.length <= 420)).toBe(true);
    expect(cjkChunks.every((c) => cjkDoc.content.includes(c.content))).toBe(true);

    const tokChunks = chunkMarkdownDocument(cjkDoc, { maxTokens: 200 });
    expect(tokChunks.length).toBeGreaterThanOrEqual(10);
    expect(tokChunks.every((c) => c.content.length <= 200)).toBe(true);

    const codeLines = [
      "```python",
      ...Array.from({ length: 40 }, (_, i) => `x_${i} = ${i} * 42  # compute item value`),
      "```",
    ];
    const codeDoc = makeDoc(codeLines.join("\n"), { docId: "code_long" });
    const codeChunks = chunkMarkdownDocument(codeDoc, { maxChars: 260 });
    expect(codeChunks.length).toBeGreaterThan(2);
    for (const ch of codeChunks) {
      expect(ch.content.startsWith("```python")).toBe(true);
      expect(ch.content.endsWith("```")).toBe(true);
    }

    const tableLines = [
      "| 编码 | 科目名称 | 说明 |",
      "| --- | --- | --- |",
      ...Array.from(
        { length: 25 },
        (_, i) => `| ITEM-${String(i).padStart(3, "0")} | 差旅费用标准第${i}项 | 需提供电子发票原件 |`,
      ),
    ];
    const tblDoc = makeDoc(tableLines.join("\n"), { docId: "table_long" });
    const tblChunks = chunkMarkdownDocument(tblDoc, { maxChars: 260 });
    expect(tblChunks.length).toBeGreaterThan(2);
    for (const ch of tblChunks) {
      expect(ch.content).toContain("| 编码 | 科目名称 | 说明 |");
      expect(ch.content).toContain("| --- | --- | --- |");
    }
  });

  it("achieves pure lexical CJK & exact-code recall via SQLite FTS5 without embeddings", async () => {
    const store = new SQLiteKnowledgeStore(":memory:");
    try {
      const doc1 = makeDoc(
        "# 财务制度\n\n差旅报销须在十五个工作日内提交电子发票与行程单，错误码 ERR-FIN-108 代表超时。",
        { docId: "fin_01", title: "差旅报销标准" },
      );
      const doc2 = makeDoc("# 办公指南\n\n会议室预约需提前两小时在内部系统登记。", {
        docId: "ops_01",
        title: "会议室指南",
      });
      for (const d of [doc1, doc2]) {
        await store.upsertDocument(d, chunkMarkdownDocument(d, { maxChars: 420 }));
      }

      const ctx = new RequestContext({
        tenant_id: "tenant_a",
        user_id: "u1",
        acl_roles: ["public"],
      });
      const hits = await store.searchHybrid(ctx, "差旅报销电子发票", null, { topK: 5 });
      expect(hits.length).toBeGreaterThanOrEqual(1);
      expect(hits[0]!.chunk.doc_id).toBe("fin_01");
      expect(hits[0]!.source_engine).toBe("sqlite_fts5_hybrid_rrf");

      const codeHits = await store.searchHybrid(ctx, "ERR-FIN-108", null, { topK: 5 });
      expect(codeHits.length).toBeGreaterThanOrEqual(1);
      expect(codeHits[0]!.chunk.doc_id).toBe("fin_01");
    } finally {
      store.close();
    }
  });
});
