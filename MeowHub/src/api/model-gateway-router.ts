/**
 * Stage 3 Southbound Model Gateway Control API Routes (`/v1/model-gateway/*`).
 */

import type { FastifyInstance } from "fastify";
import { z } from "zod";

import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const RotateProviderKeySchema = z.object({
  provider: z.string().min(1),
  new_api_key: z.string().min(8),
});

const TranslateModelIdSchema = z.object({
  canonical_model_id: z.string().min(1),
  target_cloud: z.enum(["native", "bedrock_messages", "bedrock_invoke_legacy", "vertex", "azure"]),
});

const RouteReplicaSchema = z.object({
  prefix_key: z.string().min(1),
  prompt_tokens: z.number().int().min(1),
  is_peak_burst: z.boolean().default(false),
  hour_utc: z.number().int().min(0).max(23).default(12),
});

export function registerModelGatewayRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): void {
  app.get("/v1/model-gateway/slots", { preHandler: [auth.requireApiAuth] }, async () => ({
    slots: rt.model_gateway.slot_registry.snapshot(),
    coalesced_hits: rt.model_gateway.coalescer.coalesced_hits,
    vip_human_queue_depth: rt.model_gateway.vip_human_queue.length,
  }));

  app.post(
    "/v1/model-gateway/translate-id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const parsed = TranslateModelIdSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      try {
        const translated = rt.model_gateway.cloud_mapper.translate(
          parsed.data.canonical_model_id,
          parsed.data.target_cloud,
        );
        return {
          canonical_model_id: parsed.data.canonical_model_id,
          target_cloud: parsed.data.target_cloud,
          translated_model_id: translated,
        };
      } catch (err) {
        return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.post(
    "/v1/model-gateway/keys/rotate",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      if (!caller.is_admin) {
        return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
      }
      const parsed = RotateProviderKeySchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      const keyVersion = rt.kms_vault.rotateProviderKey(
        parsed.data.provider,
        parsed.data.new_api_key,
      );
      return {
        ok: true,
        provider: parsed.data.provider.trim().toLowerCase(),
        key_version: keyVersion,
      };
    },
  );

  app.post(
    "/v1/model-gateway/replicas/route",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const parsed = RouteReplicaSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      return rt.model_gateway.replica_router.route(parsed.data);
    },
  );
}
