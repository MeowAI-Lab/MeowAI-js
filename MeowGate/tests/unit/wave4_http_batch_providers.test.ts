/**
 * Wave 4 P4 unit tests: real 50%-off HTTP batch adapters (OpenAI, Anthropic, Gemini).
 */

import { afterEach, describe, expect, it } from "vitest";

import {
  AnthropicBatchHttpAdapter,
  BatchJobStatus,
  GeminiBatchHttpAdapter,
  OpenAIBatchHttpAdapter,
  ProviderName,
  buildOfflineBatchProvidersFromEnv,
  createBatchItemRequest,
} from "../../src/index.js";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("Wave 4 HTTP Batch Providers", () => {
  const savedMode = process.env["MEOWGATE_BATCH_PROVIDER_MODE"];

  afterEach(() => {
    if (savedMode === undefined) {
      delete process.env["MEOWGATE_BATCH_PROVIDER_MODE"];
    } else {
      process.env["MEOWGATE_BATCH_PROVIDER_MODE"] = savedMode;
    }
  });

  it("executes OpenAI batch HTTP adapter lifecycle", async () => {
    const calls: Array<[string, string]> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push([method, url.pathname]);

      if (method === "POST" && url.pathname === "/v1/files") {
        return jsonResp({ id: "file_in_1" });
      }
      if (method === "POST" && url.pathname === "/v1/batches") {
        return jsonResp({
          id: "batch_oai_1",
          status: "in_progress",
          request_counts: { total: 2, completed: 0, failed: 0 },
        });
      }
      if (method === "GET" && url.pathname === "/v1/batches/batch_oai_1") {
        return jsonResp({
          id: "batch_oai_1",
          status: "completed",
          output_file_id: "file_out_1",
          request_counts: { total: 2, completed: 2, failed: 0 },
        });
      }
      if (method === "GET" && url.pathname === "/v1/files/file_out_1/content") {
        const line1 = JSON.stringify({
          custom_id: "i1",
          response: {
            body: { choices: [{ message: { content: '{"category":"billing"}' } }] },
          },
        });
        const line2 = JSON.stringify({
          custom_id: "i2",
          error: { code: "rate_limit", message: "429" },
        });
        return new Response(`${line1}\n${line2}\n`, { status: 200 });
      }
      if (method === "POST" && url.pathname === "/v1/batches/batch_oai_1/cancel") {
        return jsonResp({ id: "batch_oai_1", status: "cancelled" });
      }
      return new Response("not found", { status: 404 });
    };

    const adapter = new OpenAIBatchHttpAdapter({ apiKey: "sk-test", fetchImpl: mockFetch });
    const items = [
      createBatchItemRequest({ item_id: "i1", payload: { text: "invoice 1" } }),
      createBatchItemRequest({ item_id: "i2", payload: { text: "invoice 2" } }),
    ];
    const rec = await adapter.startBatch({
      batchId: "b1",
      model: "gpt-4o-mini",
      items,
      systemPrompt: "Classify",
    });
    expect(rec.provider).toBe(ProviderName.OPENAI);
    expect(rec.estimated_discount_pct).toBe(50);
    expect(rec.status).toBe(BatchJobStatus.RUNNING);

    const st = await adapter.getBatchStatus("b1");
    expect(st.status).toBe(BatchJobStatus.COMPLETED);

    const res = await adapter.getBatchResults("b1");
    expect(res).toHaveLength(2);
    expect(res[0]?.ok).toBe(true);
    expect(res[0]?.data).toEqual({ category: "billing" });
    expect(res[1]?.ok).toBe(false);
    expect(res[1]?.dlq).toBe(true);

    const cancelled = await adapter.cancelBatch("b1");
    expect(cancelled.status).toBe(BatchJobStatus.CANCELLED);
    expect(calls.some(([m, p]) => m === "POST" && p === "/v1/files")).toBe(true);
  });

  it("executes Anthropic and Gemini batch HTTP adapters", async () => {
    const anthFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const method = (init?.method ?? "GET").toUpperCase();
      const hdrs = new Headers(init?.headers);
      if (method === "POST" && url.pathname === "/v1/messages/batches") {
        expect(hdrs.get("x-api-key")).toBe("anth-key");
        return jsonResp({
          id: "msgbatch_1",
          processing_status: "ended",
          request_counts: { succeeded: 1 },
        });
      }
      if (method === "GET" && url.pathname === "/v1/messages/batches/msgbatch_1/results") {
        const row = JSON.stringify({
          custom_id: "a1",
          result: {
            type: "succeeded",
            message: { content: [{ type: "text", text: '{"ok": true}' }] },
          },
        });
        return new Response(`${row}\n`, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const anth = new AnthropicBatchHttpAdapter({ apiKey: "anth-key", fetchImpl: anthFetch });
    const aRec = await anth.startBatch({
      batchId: "ab1",
      model: "claude-haiku-4-5",
      items: [createBatchItemRequest({ item_id: "a1", payload: { q: "hi" } })],
      systemPrompt: "Return JSON",
    });
    expect(aRec.status).toBe(BatchJobStatus.COMPLETED);
    const aRes = await anth.getBatchResults("ab1");
    expect(aRes[0]?.ok).toBe(true);
    expect(aRes[0]?.data).toEqual({ ok: true });

    const gemFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const method = (init?.method ?? "GET").toUpperCase();
      const hdrs = new Headers(init?.headers);
      if (method === "POST" && url.pathname.endsWith(":batchGenerateContent")) {
        expect(hdrs.get("x-goog-api-key")).toBe("gem-key");
        return jsonResp({
          name: "batches/gem_1",
          metadata: { state: "JOB_STATE_RUNNING" },
        });
      }
      if (method === "GET" && url.pathname === "/v1beta/batches/gem_1") {
        return jsonResp({
          name: "batches/gem_1",
          done: true,
          response: {
            inlinedResponses: {
              inlinedResponses: [
                {
                  metadata: { key: "g1" },
                  response: {
                    candidates: [{ content: { parts: [{ text: '{"score": 95}' }] } }],
                  },
                },
              ],
            },
          },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const gem = new GeminiBatchHttpAdapter({ apiKey: "gem-key", fetchImpl: gemFetch });
    const gRec = await gem.startBatch({
      batchId: "gb1",
      model: "gemini-2.5-flash",
      items: [createBatchItemRequest({ item_id: "g1", payload: { q: "score" } })],
      systemPrompt: "Score",
    });
    expect(gRec.status).toBe(BatchJobStatus.RUNNING);
    const gRes = await gem.getBatchResults("gb1");
    expect(gRes[0]?.ok).toBe(true);
    expect(gRes[0]?.data).toEqual({ score: 95 });
  });

  it("switches batch providers to HTTP via MEOWGATE_BATCH_PROVIDER_MODE=http", () => {
    process.env["MEOWGATE_BATCH_PROVIDER_MODE"] = "http";
    const providers = buildOfflineBatchProvidersFromEnv();
    expect(providers.get(ProviderName.OPENAI)).toBeInstanceOf(OpenAIBatchHttpAdapter);
    expect(providers.get(ProviderName.ANTHROPIC)).toBeInstanceOf(AnthropicBatchHttpAdapter);
    expect(providers.get(ProviderName.GEMINI)).toBeInstanceOf(GeminiBatchHttpAdapter);
  });
});
