/**
 * Stage 2 Hosting & Elastic Sandbox Control API Routes (`/v1/hosting/*`).
 */

import type { FastifyInstance } from "fastify";
import { z } from "zod";

import {
  classifySandboxRequirement,
  CloudSandboxProviderKind,
  CrossTenantPodAccessError,
} from "../hosting/index.js";
import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const SandboxClassifySchema = z.object({
  workload_kind: z.string().default("pure_chat"),
  risk_signals: z.array(z.string()).default([]),
  pure_compute_only: z.boolean().default(false),
  multi_tenant_prod: z.boolean().default(true),
});

const SessionStoreWriteSchema = z.object({
  session_id: z.string().min(1),
  rel_path: z.string().min(1),
  content: z.string(),
});

const SandboxWebhookSchema = z.object({
  event_type: z.string().min(1),
  session_id: z.string().min(1),
  tenant_id: z.string().min(1),
  provider: z.enum(CloudSandboxProviderKind).default(CloudSandboxProviderKind.E2B),
});

export function registerHostingRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): void {
  app.get("/v1/hosting/status", { preHandler: [auth.requireApiAuth] }, async () => ({
    hosting_tier: rt.settings.hosting_tier,
    require_strong_sandbox_in_prod: rt.settings.require_strong_sandbox_in_prod,
    pod_gateway: rt.pod_gateway.statusSnapshot(),
    session_store: rt.session_store.statusSnapshot(),
    active_cloud_sandboxes: rt.sandbox_broker.active_instances.length,
    supported_cloud_providers_count: rt.sandbox_broker.listSupportedProviders().length,
    reaper_active_tracked: rt.reaper.active_tracked_count,
  }));

  app.get<{ Params: { session_id: string } }>(
    "/v1/hosting/pods/:session_id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      try {
        const route = rt.pod_gateway.resolvePodForRequest({
          session_id: request.params.session_id,
          caller_tenant_id: caller.org_id,
        });
        return { ok: true, route };
      } catch (err) {
        if (err instanceof CrossTenantPodAccessError) {
          return reply.code(403).send({ detail: err.message });
        }
        return reply.code(404).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.post(
    "/v1/hosting/sandboxes/classify",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const parsed = SandboxClassifySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      return classifySandboxRequirement(parsed.data);
    },
  );

  app.post("/v1/hosting/sandboxes/webhook", async (request, reply) => {
    const rawHeader = request.headers["x-meowhub-signature"];
    const sig = Array.isArray(rawHeader) ? (rawHeader[0] ?? "") : (rawHeader ?? "");
    const rawBody =
      typeof request.body === "string"
        ? request.body
        : JSON.stringify(request.body ?? {});
    if (!sig || !rt.sandbox_broker.verifyWebhookSignature(rawBody, sig)) {
      return reply.code(401).send({ detail: "INVALID_SANDBOX_WEBHOOK_SIGNATURE" });
    }
    const parsed = SandboxWebhookSchema.safeParse(
      typeof request.body === "string" ? JSON.parse(request.body) : (request.body ?? {}),
    );
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    try {
      const res = await rt.sandbox_broker.handleWebhookEvent(parsed.data);
      return { ok: true, ...res };
    } catch (err) {
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post(
    "/v1/hosting/session-store/write",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const parsed = SessionStoreWriteSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const receipt = rt.session_store.writeArtifact({
        tenant_id: caller.org_id,
        session_id: parsed.data.session_id,
        rel_path: parsed.data.rel_path,
        data: Buffer.from(parsed.data.content, "utf8"),
      });
      return {
        ok: true,
        ...receipt,
        mirror_error_count: rt.session_store.mirror_error_count,
      };
    },
  );

  app.get(
    "/v1/hosting/session-store/mirror-errors",
    { preHandler: [auth.requireApiAuth] },
    async (request) => {
      const caller = auth.getCaller(request);
      const errors = rt.session_store.mirror_errors.filter(
        (e) => e.tenant_id === caller.org_id || caller.is_admin,
      );
      return { count: errors.length, errors };
    },
  );
}
