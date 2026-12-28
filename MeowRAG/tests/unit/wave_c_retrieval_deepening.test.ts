/**
 * Wave C (C-02) Tests: 0-LLM QueryPlanner, Parameterized Filter AST,
 * 3-Stage Retrieval Ledger & `chunk://N` Previews.
 */

import { describe, expect, it } from "vitest";

import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  QueryRequestSchema,
  TaintLevel,
  createChunk,
  createDocument,
  createRetrievedEvidence,
} from "../../src/domain/models.js";
import {
  ChunkHandleRegistry,
  QueryPlanner,
  compileFilterAstSql,
  evaluateFilterAst,
  parseFilterGroup,
} from "../../src/retrieval/query-intelligence.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("Wave C Retrieval Deepening (QueryPlanner, Filter AST, Ledger & chunk://N)", () => {
  it("plans exact_code, multi_hop, and comparison queries with 0 LLM calls", () => {
    const planner = new QueryPlanner();
    const codePlan = planner.planZeroLlm("如何排查错误码 ERR-NET-504？");
    expect(codePlan.intent).toBe("exact_code");
    expect(codePlan.exact_codes).toContain("ERR-NET-504");
    expect(codePlan.llm_rewritten).toBe(false);

    const multiPlan = planner.planZeroLlm("服务超时重试策略是什么 以及 熔断恢复时间是多少？");
    expect(multiPlan.intent).toBe("multi_hop");
    expect(multiPlan.sub_queries).toHaveLength(2);

    const cmpPlan = planner.planZeroLlm("对比 OAuth2 与 HMAC 签名鉴权差异");
    expect(cmpPlan.intent).toBe("comparison");
  });

  it("compiles FilterGroup AST to parameterized SQL with zero injection and evaluates in memory", () => {
    const ast = parseFilterGroup({
      logic: "AND",
      predicates: [
        { field: "doc_id", op: "in", value: ["doc_a", "doc_b"] },
        { field: "title", op: "contains", value: "Policy'; DROP TABLE chunks;--" },
      ],
      groups: [
        {
          logic: "OR",
          predicates: [
            { field: "taint_level", op: "eq", value: "TRUSTED" },
            { field: "section_path", op: "eq", value: "Appendix" },
          ],
          groups: [],
        },
      ],
    });

    const [pgSql, pgParams] = compileFilterAstSql(ast, { dialect: "postgres" });
    expect(pgSql).not.toContain("DROP TABLE");
    expect(pgSql).toContain("$1");
    expect(pgParams[0]).toEqual(["doc_a", "doc_b"]);
    expect(String(pgParams[1])).toContain("DROP TABLE");

    const [sqSql, sqParams] = compileFilterAstSql(ast, { dialect: "sqlite" });
    expect(sqSql).not.toContain("DROP TABLE");
    expect(sqSql).toContain("?");
    expect(sqParams.slice(0, 2)).toEqual(["doc_a", "doc_b"]);

    const evMatch = createRetrievedEvidence({
      chunk: createChunk({
        chunk_id: "c1",
        doc_id: "doc_a",
        tenant_id: "t1",
        title: "Policy'; DROP TABLE chunks;-- Guide",
        section_path: "Intro",
        content: "content",
        taint_level: TaintLevel.TRUSTED,
      }),
      score: 0.9,
      source_engine: "hybrid",
    });
    const evMiss = createRetrievedEvidence({
      chunk: { ...evMatch.chunk, doc_id: "doc_z" },
      score: 0.9,
      source_engine: "hybrid",
    });

    expect(evaluateFilterAst(evMatch, ast)).toBe(true);
    expect(evaluateFilterAst(evMiss, ast)).toBe(false);
  });

  it("emits 3-stage retrieval_ledger and resolves `chunk://N` preview handles via kb_fetch", async () => {
    const longBody =
      "# Architecture Standards\n\n" +
      "## Retry Budget\n" +
      "All internal RPC calls enforce exponential backoff with jitter and a hard 3-attempt ceiling. " +
      "Detailed operational checklist paragraph for audit traceability. ".repeat(25);

    const docs = [
      createDocument({
        doc_id: "doc_std_1",
        tenant_id: "tenant_c02",
        title: "Architecture Standards",
        category: "engineering",
        content: longBody,
        acl_roles: ["public"],
      }),
    ];
    const container = await ServiceContainer.createLocalOffline({ initialDocuments: docs });
    try {
      const ctx = new RequestContext({
        tenant_id: "tenant_c02",
        user_id: "eng_1",
        acl_roles: ["public"],
      });

      const resp = await container.executeQuery(
        ctx,
        QueryRequestSchema.parse({
          question: "What is the RPC retry ceiling?",
          metadata_filter: {
            logic: "AND",
            predicates: [{ field: "doc_id", op: "eq", value: "doc_std_1" }],
          },
        }),
      );
      expect(resp.refused).toBe(false);
      const ledger = resp.retrieval_ledger as {
        plan: { metadata_filter_applied: boolean };
        candidates: unknown[];
        reranked: Array<{ handle: string }>;
        cited_chunk_ids: string[];
      };
      expect(ledger.plan.metadata_filter_applied).toBe(true);
      expect(ledger.candidates.length).toBeGreaterThanOrEqual(1);
      expect(ledger.reranked.length).toBeGreaterThanOrEqual(1);
      expect(ledger.reranked[0]!.handle.startsWith("chunk://")).toBe(true);
      expect(ledger.cited_chunk_ids.length).toBeGreaterThanOrEqual(1);

      const handles = new ChunkHandleRegistry({ previewChars: 120 });
      await runWithRequestContext(ctx, async () => {
        const searchRes = await container.harness.executeSingleTool({
          call: {
            call_id: "c_s1",
            name: "kb_search",
            arguments: { query: "exponential backoff", top_k: 3 },
          },
          seenCalls: new Set(),
          toolStrikes: new Map(),
          chunkHandles: handles,
        });
        const payload = JSON.parse(searchRes.content) as {
          items: Array<{
            handle: string;
            truncated_preview: boolean;
            content: string;
            full_chars: number;
          }>;
        };
        const first = payload.items[0]!;
        expect(first.handle).toBe("chunk://1");
        expect(first.truncated_preview).toBe(true);
        expect(first.content.length).toBe(120);
        expect(first.full_chars).toBeGreaterThan(120);

        const fetchRes = await container.harness.executeSingleTool({
          call: { call_id: "c_f1", name: "kb_fetch", arguments: { doc_id: "chunk://1" } },
          seenCalls: new Set(),
          toolStrikes: new Map(),
          chunkHandles: handles,
        });
        const fetched = JSON.parse(fetchRes.content) as { handle: string; content: string };
        expect(fetched.handle).toBe("chunk://1");
        expect(fetched.content.length).toBe(first.full_chars);
      });
    } finally {
      await container.shutdown();
    }
  });
});
