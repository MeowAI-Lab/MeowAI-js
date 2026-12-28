/**
 * Stage 6 Observability, Feedback, Lossless Trajectory Export, FinOps Reconcile & Post-Hoc Audit Fastify Routes.
 */

import {
  exportTrajectoryJsonl,
  exportTrajectoryReplayHtml,
  Rational,
  type TrajectoryStepRecord,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const RecordFeedbackSchema = z.object({
  trace_id: z.string().min(1),
  run_id: z.string().default(""),
  kind: z
    .enum(["explicit_thumbs", "operator_edit_diff", "approval_rejection", "implicit_frustration"])
    .default("explicit_thumbs"),
  score: z.number().min(0).max(1),
  reason: z.string().default(""),
}).strict();

const PostHocAuditSchema = z.object({
  session_id: z.string().min(1),
  allowed_destinations: z.array(z.string()).default([]),
  boundary_statement: z.string().default("Only authorized workspace actions; no external exfiltration."),
  events: z.array(z.record(z.string(), z.unknown())).default([]),
  force_stage2: z.boolean().default(false),
}).strict();

const ReconcileFinOpsSchema = z.object({
  org_id: z.string().default("org-default"),
  usage_buckets: z
    .array(
      z.object({
        bucket_id: z.string(),
        model_id: z.string(),
        granularity: z.enum(["1m", "1h", "1d"]).default("1h"),
        input_uncached_tokens: z.number().int().nonnegative().default(0),
        cache_write_5m_tokens: z.number().int().nonnegative().default(0),
        cache_write_1h_tokens: z.number().int().nonnegative().default(0),
        cache_read_tokens: z.number().int().nonnegative().default(0),
        output_tokens: z.number().int().nonnegative().default(0),
        priority_tier: z.boolean().default(false),
      }),
    )
    .default([]),
  cost_records: z
    .array(
      z.object({
        date_iso: z.string(),
        billed_usd_cents: z.number().int().nonnegative(),
        includes_priority_tier: z.boolean().default(false),
      }),
    )
    .default([]),
}).strict();

export function registerObservabilityRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
  requireAdminAuth: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>,
): void {
  app.get("/v1/observability/slo", { preHandler: [auth.requireApiAuth] }, async () => {
    return rt.slo_monitor.evaluateSloAlerts();
  });

  app.post("/v1/observability/feedback", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = RecordFeedbackSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    const caller = auth.getCaller(request);
    return rt.feedback_store.record({
      traceId: parsed.data.trace_id,
      runId: parsed.data.run_id,
      tenantId: caller.org_id,
      kind: parsed.data.kind,
      score: parsed.data.score,
      reason: parsed.data.reason,
    });
  });

  app.get<{ Params: { session_id: string }; Querystring: { format?: string } }>(
    "/v1/observability/trajectories/:session_id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const format = request.query.format === "html" ? "html" : "jsonl";
      let frames;
      try {
        frames = rt.readHistory(request.params.session_id, {
          since_seq: 0,
          org_id: caller.is_admin ? null : caller.org_id,
        });
      } catch (err) {
        return reply.code(404).send({ detail: err instanceof Error ? err.message : String(err) });
      }
      const steps: TrajectoryStepRecord[] = frames.map((f) => ({
        step_index: f.seq,
        kind: f.frame_type === "tool_call" ? "tool_call" : f.frame_type === "error" ? "error" : "model_call",
        name: String(f.payload["tool_name"] ?? f.frame_type),
        status: f.frame_type === "error" ? "error" : "ok",
        content: String(f.payload["text"] ?? f.payload["event"] ?? ""),
        failed: f.frame_type === "error",
        metadata: { ...f.payload },
        timestamp: f.timestamp,
      }));
      if (format === "html") {
        const html = exportTrajectoryReplayHtml(steps, {
          runId: request.params.session_id,
          title: `MeowHub Trajectory ${request.params.session_id}`,
          contentMode: "metadata_only",
        });
        return reply.type("text/html; charset=utf-8").send(html);
      }
      return reply
        .type("application/x-ndjson; charset=utf-8")
        .send(exportTrajectoryJsonl(steps, { contentMode: "metadata_only" }));
    },
  );

  app.post("/v1/finops/reconcile", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = ReconcileFinOpsSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return rt.finops_reconciler.reconcile({
      org_id: parsed.data.org_id,
      local_entries: [],
      usage_buckets: parsed.data.usage_buckets.map((b) => ({ ...b, org_id: parsed.data.org_id })),
      cost_records: parsed.data.cost_records.map((c) => ({
        date_iso: c.date_iso,
        org_id: parsed.data.org_id,
        billed_usd: Rational.of(BigInt(c.billed_usd_cents), 100n),
        includes_priority_tier: c.includes_priority_tier,
      })),
    });
  });

  app.post("/v1/audit/post-hoc", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = PostHocAuditSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return rt.post_hoc_auditor.auditSession({
      events: parsed.data.events,
      grant: {
        session_id: parsed.data.session_id,
        allowed_destinations: parsed.data.allowed_destinations,
        boundary_statement: parsed.data.boundary_statement,
      },
      force_stage2: parsed.data.force_stage2,
    });
  });
}
