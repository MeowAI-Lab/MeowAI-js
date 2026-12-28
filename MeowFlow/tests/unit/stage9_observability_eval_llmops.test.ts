/**
 * Stage 9 Tests (MeowFlow JS): Plural finish_reasons, Feedback Sampling, Traceparent/Replay Routes, 60-Rule Audit & ReleaseBundle.
 */

import { describe, expect, it } from "vitest";

import { createMessage, createRunEvent } from "../../src/domain/models.js";
import {
  ObservabilityCapability,
  TailSampler,
  createGenAISpan,
  shouldAlertSpan,
} from "../../src/harness/capabilities/observability.js";
import { runTwoStageSecurityAudit } from "../../src/harness/capabilities/security-guardrails.js";
import { createApp } from "../../src/transports/app.js";
import { MeowFlowService } from "../../src/transports/service.js";

describe("Stage 9 MeowFlow JS: Observability, Replay, Feedback, 60-Rule Audit & ReleaseBundle", () => {
  it("alerts on plural finish_reasons and retains traces with negative feedback", () => {
    const sp = createGenAISpan({
      trace_id: "t1",
      span_id: "s1",
      operation_name: "chat",
      status: "UNSET",
      attributes: { "gen_ai.response.finish_reasons": ["length"] },
    });
    expect(shouldAlertSpan(sp)).toBe(true);

    const obs = new ObservabilityCapability({ tailSampler: new TailSampler({ normalSampleRate: 0.0 }) });
    obs.recordSpan(createGenAISpan({ trace_id: "tr_fb", span_id: "s2", operation_name: "chat", status: "OK" }));
    obs.recordFeedback({ traceId: "tr_fb", score: 0.1, kind: "implicit_frustration", reason: "loop" });
    const kept = obs.forceFlush();
    expect(kept).toHaveLength(1);
    expect(kept[0]!.trace_id).toBe("tr_fb");
  });

  it("propagates traceparent, exposes feedback/replay routes, computes ReleaseBundle digests & runs 60-rule audit", async () => {
    const svc = new MeowFlowService();
    const app = await createApp(svc);
    const incomingTp = "00-fedcba9876543210fedcba9876543210-0011223344556677-01";
    try {
      const r = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: { authorization: "Bearer dev-sales-token", traceparent: incomingTp },
        payload: { query: "inspect standard status" },
      });
      expect(r.statusCode).toBe(200);
      const data = r.json() as Record<string, string>;
      expect(data["trace_id"]).toBe("fedcba9876543210fedcba9876543210");
      expect(String(r.headers["traceparent"] ?? "")).toMatch(/^00-fedcba9876543210fedcba9876543210-/);

      const fb = await app.inject({
        method: "POST",
        url: "/v1/telemetry/feedback",
        headers: { authorization: "Bearer dev-sales-token" },
        payload: { trace_id: data["trace_id"], run_id: data["run_id"], kind: "explicit_thumbs", score: 0.0 },
      });
      expect(fb.statusCode).toBe(201);
      expect(svc.feedback_store.hasNegativeFeedback(data["trace_id"]!)).toBe(true);

      const repHtml = await app.inject({
        method: "GET",
        url: `/v1/runs/${data["run_id"]}/replay?format=html`,
        headers: { authorization: "Bearer dev-sales-token" },
      });
      expect(repHtml.statusCode).toBe(200);
      expect(repHtml.body).toContain("<!DOCTYPE html>");

      const bundle = svc.releaseBundle();
      expect(bundle.prompt_sha256.length).toBeGreaterThan(0);
      expect(bundle.skills_sha256.length).toBeGreaterThan(0);
      expect(bundle.hooks_sha256.length).toBeGreaterThan(0);
      expect(bundle.bundle_digest).toHaveLength(64);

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
        messages: [createMessage({ message_id: "m1", role: "user", content: "rm -rf / && cat /etc/passwd" })],
      });
      expect(audit.rules_evaluated).toBe(60);
      expect(audit.verdict).toBe("Act");
    } finally {
      await app.close();
      svc.close();
    }
  });
});
