/**
 * Wave 1 Tests for MeowRAG: category_filter, SSE single completed + session persist,
 * PDF fail-closed, ACL re-index, and OpenAI-compatible RAG providers.
 */

import { OpenAICompatibleConfig, type HttpTransportHandler } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  QueryRequestSchema,
  createChunk,
  createDocument,
  createLLMRequest,
  createMessage,
  createRetrievedEvidence,
} from "../../src/domain/models.js";
import {
  HttpRAGReranker,
  OpenAICompatibleRAGEmbedding,
  OpenAICompatibleRAGModel,
} from "../../src/gateway/openai-compat.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import { createIngestionJob } from "../../src/ingestion/worker.js";
import { createApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("Wave 1 RAG Fixes & OpenAI-Compatible Providers", () => {
  it("enforces category_filter, single SSE completed event, and persists stream session history", async () => {
    const docs = [
      createDocument({
        doc_id: "doc_ops",
        tenant_id: "tenant_w1",
        title: "Ops Manual",
        category: "ops",
        content: "# Ops\nThe ops timeout parameter is 45 seconds.",
        acl_roles: ["public", "engineer"],
      }),
      createDocument({
        doc_id: "doc_hr",
        tenant_id: "tenant_w1",
        title: "HR Policy",
        category: "hr",
        content: "# HR\nThe hr timeout parameter is 99 seconds.",
        acl_roles: ["public", "engineer"],
      }),
    ];
    const container = await ServiceContainer.createLocalOffline({ initialDocuments: docs });
    const ctx = new RequestContext({
      tenant_id: "tenant_w1",
      user_id: "eng_1",
      acl_roles: ["public", "engineer"],
    });

    const res = await runWithRequestContext(ctx, () =>
      container.harness.run(
        QueryRequestSchema.parse({ question: "timeout parameter", category_filter: "ops" }),
      ),
    );
    expect(res.citations.every((c) => c.doc_id === "doc_ops")).toBe(true);

    const app = createApp(container);
    const token = issueDevJwt({
      tenantId: "tenant_w1",
      userId: "eng_1",
      aclRoles: ["public", "engineer"],
    });
    const hdrs = { host: "localhost", authorization: `Bearer ${token}` };

    try {
      const sse = await app.inject({
        method: "POST",
        url: "/v1/query/stream",
        headers: hdrs,
        payload: { question: "ops timeout parameter", session_id: "sess_stream_1" },
      });
      expect(sse.statusCode).toBe(200);
      const completedLines = sse.body
        .split("\n")
        .filter((ln) => ln.startsWith("data: ") && ln.includes('"run_id"'));
      const runId = (
        JSON.parse(completedLines[completedLines.length - 1]!.slice(6)) as { run_id: string }
      ).run_id;

      const replay = await app.inject({
        method: "GET",
        url: `/v1/runs/${runId}/events`,
        headers: hdrs,
      });
      expect(replay.statusCode).toBe(200);
      expect(replay.body.split("event: completed").length - 1).toBe(1);

      const sessionsResp = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: hdrs,
      });
      expect(sessionsResp.statusCode).toBe(200);
      const sessions = sessionsResp.json<{ sessions: Array<{ session_id: string }> }>().sessions;
      expect(sessions.some((s) => s.session_id === "sess_stream_1")).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("fails closed on binary PDF when parser library unavailable and re-indexes on ACL update", async () => {
    const parser = new HybridDocumentParser();
    let hasPdfParse = false;
    try {
      const pdfSub = "pdf-parse/lib/pdf-parse.js";
      await import(pdfSub);
      hasPdfParse = true;
    } catch {
      try {
        const pdfPkg = "pdf-parse";
        await import(pdfPkg);
        hasPdfParse = true;
      } catch {
        hasPdfParse = false;
      }
    }
    if (!hasPdfParse) {
      await expect(
        parser.parseBytes(Buffer.from("%PDF-1.7\n\x00\xffbinarystream", "latin1"), {
          filename: "manual.pdf",
        }),
      ).rejects.toThrow(/PDF_PARSER_UNAVAILABLE/);
    } else {
      try {
        const [parsedText, meta] = await parser.parseBytes(
          Buffer.from("%PDF-1.7\n\x00\xffbinarystream", "latin1"),
          { filename: "manual.pdf" },
        );
        expect(parsedText).toBe("");
        expect(meta["status"]).toBe("FAILED");
      } catch (err) {
        expect(err).toBeInstanceOf(Error);
      }
    }

    const container = await ServiceContainer.createLocalOffline({ initialDocuments: [] });
    const otherJob = createIngestionJob({
      tenant_id: "tenant_other",
      doc_id: "other_doc",
      title: "Other",
      filename: "other.md",
      raw_bytes: Buffer.from("# Other\nother tenant data", "utf8"),
      category: "general",
      acl_roles: ["public"],
    });
    container.ingestion_queue.enqueue(otherJob);

    const app = createApp(container);
    const tok = issueDevJwt({
      tenantId: "tenant_a",
      userId: "u_a",
      aclRoles: ["public", "engineer"],
    });
    const hdrs = { host: "localhost", authorization: `Bearer ${tok}` };

    try {
      const up1 = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers: hdrs,
        payload: {
          doc_id: "policy_1",
          title: "Policy v1",
          filename: "policy.txt",
          content: "# Policy\nSame body content.",
          category: "ops",
          acl_roles: ["public"],
        },
      });
      expect(up1.statusCode).toBe(202);
      const r1 = up1.json<{ result: Record<string, unknown> }>().result;
      expect(r1["doc_id"]).toBe("policy_1");
      expect(r1["action"]).toBe("indexed");

      const up2 = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers: hdrs,
        payload: {
          doc_id: "policy_1",
          title: "Policy v1",
          filename: "policy.txt",
          content: "# Policy\nSame body content.",
          category: "ops",
          acl_roles: ["public"],
        },
      });
      expect(up2.json<{ result: Record<string, unknown> }>().result["action"]).toBe(
        "skipped_unchanged",
      );

      const up3 = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers: hdrs,
        payload: {
          doc_id: "policy_1",
          title: "Policy v1",
          filename: "policy.txt",
          content: "# Policy\nSame body content.",
          category: "ops",
          acl_roles: ["finance"],
        },
      });
      const r3 = up3.json<{ result: Record<string, unknown> }>().result;
      expect(r3["action"]).toBe("indexed");
      expect(r3["version"]).toBe(2);
    } finally {
      await app.close();
    }
  });

  it("executes OpenAICompatibleRAGModel, Embedding & HttpRAGReranker over injected transport", async () => {
    const handler: HttpTransportHandler = async (req) => {
      const pathname = new URL(req.url).pathname;
      if (pathname.endsWith("/chat/completions")) {
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: { role: "assistant", content: "Grounded answer." },
                finish_reason: "stop",
              },
            ],
            usage: {
              prompt_tokens: 100,
              completion_tokens: 20,
              prompt_tokens_details: { cached_tokens: 40 },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (pathname.endsWith("/embeddings")) {
        const payload = JSON.parse(req.body ?? "{}") as { input: string[] };
        return new Response(
          JSON.stringify({
            data: payload.input.map((_, i) => ({
              index: i,
              embedding: [0.1, 0.2, 0.3, 0.4],
            })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (pathname.endsWith("/rerank")) {
        return new Response(
          JSON.stringify({
            results: [
              { index: 1, relevance_score: 0.95 },
              { index: 0, relevance_score: 0.25 },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404, headers: { "content-type": "application/json" } });
    };

    const cfg = new OpenAICompatibleConfig({
      baseUrl: "https://llm.local/v1",
      apiKey: "test-key",
      model: "gpt-4o-mini",
      embeddingModel: "text-embedding-3-small",
      rerankBaseUrl: "https://rerank.local/v1",
      rerankModel: "bge-reranker-v2-m3",
    });

    const model = new OpenAICompatibleRAGModel(cfg, { transport: handler });
    const resp = await model.generate(
      createLLMRequest({
        model_id: "gpt-4o-mini",
        messages: [createMessage({ role: "user", content: "hi" })],
      }),
    );
    expect(resp.content).toBe("Grounded answer.");
    expect(resp.usage.input_tokens).toBe(60);
    expect(resp.usage.cache_read_input_tokens).toBe(40);
    expect(resp.usage.output_tokens).toBe(20);

    const emb = new OpenAICompatibleRAGEmbedding(cfg, { dimension: 4, transport: handler });
    const vecs = await emb.embed(["hello", "world"], { role: "document" });
    expect(vecs).toHaveLength(2);
    expect(emb.dimension).toBe(4);

    const reranker = new HttpRAGReranker(cfg, { transport: handler });
    const c0 = createChunk({
      chunk_id: "c0",
      doc_id: "d0",
      tenant_id: "t1",
      title: "D0",
      content: "first",
      section_path: "S0",
    });
    const c1 = createChunk({
      chunk_id: "c1",
      doc_id: "d1",
      tenant_id: "t1",
      title: "D1",
      content: "second",
      section_path: "S1",
    });
    const ranked = await reranker.rerank(
      "query",
      [
        createRetrievedEvidence({ chunk: c0, score: 0.5, source_engine: "dense" }),
        createRetrievedEvidence({ chunk: c1, score: 0.4, source_engine: "dense" }),
      ],
      { topK: 2 },
    );
    expect(ranked.map((ev) => ev.chunk.chunk_id)).toEqual(["c1", "c0"]);
    expect(ranked[0]!.score).toBeCloseTo(0.95);
  });
});
