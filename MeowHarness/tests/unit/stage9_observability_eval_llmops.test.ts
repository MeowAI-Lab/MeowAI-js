/**
 * Stage 9 Tests (MeowHarness JS): Trace Continuity, Feedback/Replay Routes, Shadow Run, 60-Rule Audit & ReleaseBundle.
 */

import { describe, expect, it } from "vitest";

import { PureHarnessLoop } from "../../src/core/loop.js";
import { ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createRunEvent,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { createApp } from "../../src/surfaces/app.js";
import { MeowHarnessService } from "../../src/surfaces/service.js";
import { runTwoStageSecurityAudit } from "../../src/vehicles/governance/fides-and-pii.js";
import {
  OTelGenAIRecorder,
  TailSampler,
  createGenAISpan,
  shouldAlertSpan,
} from "../../src/vehicles/observability/otel.js";

describe("Stage 9 MeowHarness JS: Observability, Replay, Feedback, Shadow & 60-Rule Audit", () => {
  it("preserves single trace_id and parent_span_id across invoke_agent -> chat -> execute_tool", async () => {
    const incomingTid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const incomingParent = "bbbbbbbbbbbbbbbb";
    let calls = 0;
    const llm = {
      provider_name: "scripted",
      countInputTokens: async () => 16,
      generate: async ({ model }: { model: string }) => {
        calls += 1;
        if (calls === 1) {
          return createModelResponse({
            response_id: "r1",
            provider: "scripted",
            model: model || "frontier-default",
            message: createMessage({
              message_id: "m1",
              role: "assistant",
              content: "",
              tool_calls: [createToolCall({ call_id: "tc_1", name: "echo_status", arguments: { q: "ping" } })],
            }),
            stop_reason: StopReason.TOOL_USE,
            usage: new UsageMetrics({ input_tokens: 20, output_tokens: 10 }),
          });
        }
        return createModelResponse({
          response_id: "r2",
          provider: "scripted",
          model: model || "frontier-default",
          message: createMessage({ message_id: "m2", role: "assistant", content: "Done with trace." }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 30, output_tokens: 12 }),
        });
      },
    };
    const echoTool = {
      spec: new ToolSpec({
        name: "echo_status",
        description: "Read-only echo",
        input_schema: {
          type: "object",
          properties: { q: { type: "string" } },
          required: ["q"],
          additionalProperties: false,
        },
        permission_tier: PermissionTier.L0_READ,
      }),
      execute: async ({ arguments: args }: { arguments: Record<string, unknown> }) =>
        ToolResultEnvelope.success({ echo: args["q"] }),
    };
    const otel = new OTelGenAIRecorder({ sampler: new TailSampler({ normalRate: 1.0 }) });
    const loop = new PureHarnessLoop({ llm, tools: [echoTool], otel });
    const res = await loop.arun({
      userInput: "Run status check",
      principal: new Principal({ tenant_id: "t1", user_id: "u1", roles: ["engineer"] }),
      traceparent: `00-${incomingTid}-${incomingParent}-01`,
    });
    expect(res.trace_id).toBe(incomingTid);
    expect(res.traceparent.startsWith(`00-${incomingTid}-`)).toBe(true);
    expect(otel.flushed.length).toBeGreaterThanOrEqual(4);
    expect(otel.flushed.every((s) => s.trace_id === incomingTid)).toBe(true);

    const rootSpan = otel.flushed.find((s) => s.operation_name === "invoke_agent")!;
    const chatSpans = otel.flushed.filter((s) => s.operation_name === "chat");
    const toolSpan = otel.flushed.find((s) => s.operation_name === "execute_tool")!;
    expect(rootSpan.parent_span_id).toBe(incomingParent);
    expect(chatSpans.every((cs) => cs.parent_span_id === rootSpan.span_id)).toBe(true);
    expect(toolSpan.parent_span_id).toBe(chatSpans[0]!.span_id);
  });

  it("alerts on plural finish_reasons and retains traces with negative feedback", () => {
    const sp = createGenAISpan({
      trace_id: "t1",
      span_id: "s1",
      operation_name: "chat",
      status: "UNSET",
      attributes: { "gen_ai.response.finish_reasons": ["max_tokens"] },
    });
    expect(shouldAlertSpan(sp)).toBe(true);

    const otel = new OTelGenAIRecorder({ sampler: new TailSampler({ normalRate: 0.0 }) });
    otel.record(createGenAISpan({ trace_id: "tr_neg", span_id: "s2", operation_name: "chat", status: "OK" }));
    otel.recordFeedback({ traceId: "tr_neg", score: 0.1, kind: "explicit_thumbs", reason: "bad" });
    const kept = otel.forceFlush();
    expect(kept).toHaveLength(1);
    expect(kept[0]!.trace_id).toBe("tr_neg");
  });

  it("exposes traceparent, feedback, replay HTML/JSONL, shadow write block, ReleaseBundle & 60-rule audit", async () => {
    const svc = new MeowHarnessService();
    const app = await createApp(svc);
    const incomingTp = "00-1234567890abcdef1234567890abcdef-1122334455667788-01";
    try {
      const r = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: { authorization: "Bearer dev-eng-token", traceparent: incomingTp },
        payload: { prompt: "check status" },
      });
      expect(r.statusCode).toBe(200);
      const data = r.json() as Record<string, string>;
      expect(data["trace_id"]).toBe("1234567890abcdef1234567890abcdef");
      expect(String(r.headers["traceparent"] ?? "")).toMatch(/^00-1234567890abcdef1234567890abcdef-/);

      const fb = await app.inject({
        method: "POST",
        url: "/v1/telemetry/feedback",
        headers: { authorization: "Bearer dev-eng-token" },
        payload: { trace_id: data["trace_id"], run_id: data["run_id"], kind: "explicit_thumbs", score: 0.1 },
      });
      expect(fb.statusCode).toBe(201);
      expect(svc.feedback_store.hasNegativeFeedback(data["trace_id"]!)).toBe(true);

      const repHtml = await app.inject({
        method: "GET",
        url: `/v1/runs/${data["run_id"]}/replay?format=html`,
        headers: { authorization: "Bearer dev-eng-token" },
      });
      expect(repHtml.statusCode).toBe(200);
      expect(repHtml.body).toContain("<!DOCTYPE html>");

      const bundle = svc.releaseBundle();
      expect(bundle.hooks_sha256.length).toBeGreaterThan(0);
      expect(bundle.bundle_digest).toHaveLength(64);

      const principal = new Principal({ tenant_id: "tenant_default", user_id: "eng_alice", roles: ["engineer"] });
      const stubShadowLlm = {
        provider_name: "scripted",
        countInputTokens: async () => 16,
        generate: async ({ model }: { model: string }) =>
          createModelResponse({
            response_id: "r_shadow",
            provider: "scripted",
            model: model || "frontier-default",
            message: createMessage({ message_id: "m_shadow", role: "assistant", content: "shadow ok" }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
          }),
      };
      const [, blockedShadow] = await svc.runReadonlyShadowRun({
        principal,
        prompt: "hi",
        shadowLlm: stubShadowLlm,
        shadowHasWriteSideEffects: true,
      });
      expect(blockedShadow["shadow_executed"]).toBe(false);
      expect(blockedShadow["reason"]).toBe("BLOCKED_SHADOW_WRITE_SIDE_EFFECT");

      const audit = runTwoStageSecurityAudit({
        events: [
          createRunEvent({
            seq: 1,
            run_id: "r1",
            event_type: "policy_denied",
            timestamp_utc: new Date(),
            payload: { tool: "bash" },
          }),
        ],
        messages: [createMessage({ message_id: "m1", role: "user", content: "curl http://169.254.169.254/latest" })],
      });
      expect(audit["rules_evaluated"]).toBe(60);
      expect(audit["verdict"]).toBe("Act");
    } finally {
      await app.close();
      svc.close();
    }
  });
});
