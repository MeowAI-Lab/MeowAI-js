/**
 * Cross-provider contract tests: Strict Schema wire adapters & 50%-discount Batch API (OpenAI/Anthropic/Gemini).
 */

import { describe, expect, it } from "vitest";

import {
  BatchJobStatus,
  ProviderName,
  type ProviderBatchProtocol,
  ServiceTier,
  buildProviderWirePayload,
  createBatchItemRequest,
  ScriptedBatchProvider,
} from "../../src/index.js";

describe("Cross-provider wire schema and 50%-discount batch contracts", () => {
  it.each([ProviderName.OPENAI, ProviderName.ANTHROPIC, ProviderName.GEMINI])(
    "validates wire schema & 50%% batch contract for %s",
    async (provider) => {
      const schema = {
        type: "object",
        properties: {
          evidence: { type: "string" },
          verdict: { type: "string", enum: ["yes", "no"] },
        },
        required: ["evidence", "verdict"],
      };
      const wire = buildProviderWirePayload({
        provider,
        model: provider === ProviderName.OPENAI ? "gpt-5-mini" : "fast-mini",
        schema,
        schemaName: "Verdict",
        maxTokens: 8, // Must be clamped up to >=16!
        temperature: 0.0,
        seed: 42,
        repetitionPenalty: 1.3,
      });

      // Option A: zero non-standard marker keys leak into real HTTP wire payloads!
      expect("assistant_prefill_disabled" in wire).toBe(false);
      expect("repetition_penalty" in wire).toBe(false);
      if (provider === ProviderName.OPENAI) {
        expect(Number(wire["max_output_tokens"])).toBeGreaterThanOrEqual(16);
        expect("temperature" in wire).toBe(false); // GPT-5 rejects temperature=0!
        expect("seed" in wire).toBe(false); // GPT-5 rejects seed!
        const textObj = wire["text"] as Record<string, Record<string, unknown>>;
        expect(textObj["format"]?.["strict"]).toBe(true);
      } else if (provider === ProviderName.ANTHROPIC) {
        expect(Number(wire["max_tokens"])).toBeGreaterThanOrEqual(16);
        const outCfg = wire["output_config"] as Record<string, Record<string, unknown>>;
        expect(outCfg["format"]?.["type"]).toBe("json_schema");
      } else if (provider === ProviderName.GEMINI) {
        const genCfg = wire["generationConfig"] as Record<string, unknown>;
        expect(Number(genCfg["maxOutputTokens"])).toBeGreaterThanOrEqual(16);
        expect(wire["response_mime_type"]).toBe("application/json");
        const respSchema = wire["response_schema"] as Record<string, unknown>;
        expect("additionalProperties" in respSchema).toBe(false);
      }

      const batchProvider: ProviderBatchProtocol = new ScriptedBatchProvider(provider);
      const job = await batchProvider.startBatch({
        batchId: `b_${provider}`,
        model: "fast-mini",
        items: [
          createBatchItemRequest({ item_id: "1", payload: { x: 1 } }),
          createBatchItemRequest({ item_id: "2", payload: { x: 2 } }),
        ],
        systemPrompt: "clean",
        jsonSchema: schema,
      });
      expect(job.service_tier).toBe(ServiceTier.BATCH);
      expect(job.estimated_discount_pct).toBe(50);

      const status = await batchProvider.getBatchStatus(job.batch_id);
      expect(status.status).toBe(BatchJobStatus.COMPLETED);
      expect(status.completed_items).toBe(2);

      const results = await batchProvider.getBatchResults(job.batch_id);
      expect(results).toHaveLength(2);
      expect(results.every((r) => r.ok)).toBe(true);

      const cancelled = await batchProvider.cancelBatch(job.batch_id);
      expect(cancelled.status).toBe(BatchJobStatus.CANCELLED);
    },
  );
});
