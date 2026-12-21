/**
 * Unit tests for fence-aware chunking, embedding fail-fast probe, and 4-step compaction.
 */

import { describe, expect, it } from "vitest";

import { EmbeddingDimensionMismatchError } from "../../src/domain/errors.js";
import { createDocument, createMessage } from "../../src/domain/models.js";
import type { EmbeddingProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { sawtoothSnipCompact, spillLargeToolOutput } from "../../src/harness/compaction.js";
import {
  chunkMarkdownDocument,
  validateEmbeddingProvider,
} from "../../src/ingestion/chunking.js";
import { InMemoryBlobSpillStore, utf8TruncateLines } from "../../src/storage/memory-store.js";

describe("Chunking, Embedding Fail-Fast & Compaction", () => {
  it("preserves fenced code blocks and puts contextual breadcrumb only in index_text", () => {
    const doc = createDocument({
      doc_id: "doc_bus_cfg",
      tenant_id: "tenant_default",
      title: "PROTO-2 配置指南",
      content:
        "# PROTO-2 配置指南\n\n" +
        "## 1. JSON 场景报文\n" +
        "```json\n" +
        '{"bus": 1, "group": "zone_a", "level": 85}\n' +
        "```\n\n" +
        "## 2. 接线说明\n" +
        "单条 BUS 总线最长 300 米，禁止接强电。\n",
    });
    const chunks = chunkMarkdownDocument(doc, { maxChars: 120 });
    expect(chunks.length).toBeGreaterThanOrEqual(2);
    const codeChunks = chunks.filter((c) => c.content.includes("```json"));
    expect(codeChunks).toHaveLength(1);
    expect(codeChunks[0]!.content).toContain('"level": 85');
    expect(codeChunks[0]!.content.split("```").length - 1).toBe(2);
    expect(codeChunks[0]!.content).not.toContain("[上下文路径:");
    expect(codeChunks[0]!.index_text).toContain(
      "[上下文路径: PROTO-2 配置指南 › PROTO-2 配置指南 › 1. JSON 场景报文]",
    );
  });

  it("fails fast on embedding dimension mismatch", async () => {
    const good = new MockEmbeddingProvider({ dimension: 64 });
    await validateEmbeddingProvider(good);
    expect(good.role_history).toEqual(["query"]);

    const broken: EmbeddingProvider = {
      model_id: "broken-embed",
      dimension: 64,
      async embed(texts) {
        return texts.map(() => new Array<number>(32).fill(0.1));
      },
    };
    await expect(validateEmbeddingProvider(broken)).rejects.toThrow(
      EmbeddingDimensionMismatchError,
    );
  });

  it("spills >30KB tool output to BlobSpillStore and keeps compact preview stub", async () => {
    const spill = new InMemoryBlobSpillStore();
    const large = "系统设备日志行 ".repeat(5000);
    const [stub, truncated, uri] = await spillLargeToolOutput({
      toolName: "kb_fetch",
      content: large,
      spillStore: spill,
      thresholdBytes: 30720,
    });
    expect(truncated).toBe(true);
    expect(uri).not.toBeNull();
    expect(Buffer.byteLength(stub, "utf8")).toBeLessThan(5000);
    expect(await spill.getSpill(uri!)).toBe(large);
  });

  it("never splits atomic tool pairs or drops pinned L1 system prompt during sawtooth compaction", () => {
    const msgs = [
      createMessage({ role: "system", content: "L1 不可变安全规则", pinned: true }),
      createMessage({ role: "user", content: `第一轮旧问题 ${"A".repeat(200)}` }),
      createMessage({
        role: "assistant",
        content: "",
        tool_calls: [{ call_id: "c1", name: "kb_search", arguments: { query: "old" } }],
      }),
      createMessage({
        role: "tool",
        content: `旧工具结果 ${"B".repeat(300)}`,
        tool_call_id: "c1",
        tool_name: "kb_search",
      }),
      createMessage({ role: "assistant", content: `第一轮回答 ${"C".repeat(200)}` }),
      createMessage({ role: "user", content: "最新问题：ERR-SYS-402 怎么排查？" }),
      createMessage({
        role: "assistant",
        content: "",
        tool_calls: [{ call_id: "c2", name: "kb_grep", arguments: { pattern: "ERR-SYS-402" } }],
      }),
      createMessage({
        role: "tool",
        content: "最新工具结果",
        tool_call_id: "c2",
        tool_name: "kb_grep",
      }),
    ];
    const compacted = sawtoothSnipCompact(msgs, {
      contextLimitTokens: 1000,
      observedContextTokens: 900,
      highWatermark: 0.8,
      lowWatermark: 0.5,
    });

    expect(compacted[0]!.role).toBe("system");
    expect(compacted[0]!.pinned).toBe(true);

    const declaredCallIds = new Set<string>();
    for (const m of compacted) {
      if (m.role === "assistant") {
        for (const tc of m.tool_calls) declaredCallIds.add(tc.call_id);
      }
    }
    for (const m of compacted) {
      if (m.role === "tool") {
        expect(declaredCallIds.has(m.tool_call_id ?? "")).toBe(true);
      }
    }
  });

  it("truncates lines by UTF-8 bytes without breaking multibyte CJK characters", () => {
    const [text, nextLine] = utf8TruncateLines(["企业级系统测试行".repeat(5), "第二行"], {
      startLineNo: 1,
      maxBytes: 30,
    });
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(30);
    expect(Buffer.from(text, "utf8").toString("utf8")).toBe(text);
    expect(nextLine).toBe(2);
  });
});
