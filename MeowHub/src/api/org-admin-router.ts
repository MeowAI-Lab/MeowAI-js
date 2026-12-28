/**
 * Stage 5 Org Admin & Compliance HTTP Routes for Fastify Control Plane.
 */

import { Rational } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import {
  ComplianceViolationError,
  DataClassification,
} from "../governance/compliance-delivery.js";
import {
  BillingUnitMismatchError,
  WorkspaceArchiveConfirmationError,
} from "../governance/org-admin.js";
import type { MeowHubRuntime } from "../runtime.js";

const CreateWorkspaceSchema = z.object({
  workspace_id: z.string().min(2).max(64),
  org_id: z.string().default("org-default"),
  name: z.string().min(1).max(128),
  environment: z.string().default("production"),
  allowed_inference_geos: z.array(z.string()).default(["cn-shanghai"]),
}).strict();

const ArchiveWorkspaceSchema = z.object({
  confirm_irreversible: z.string(),
}).strict();

const UpdateGeoPolicySchema = z.object({
  allowed_inference_geos: z.array(z.string()).min(1),
}).strict();

const IssueKeySchema = z.object({
  principal_id: z.string().min(1),
  auth_kind: z.enum(["static_api_key", "oidc_service_account"]).default("static_api_key"),
}).strict();

const RegisterFixedReleaseSchema = z.object({
  org_id: z.string().default("org-default"),
  workspace_id: z.string().default("ws-default"),
  total_quota: z.number().positive(),
  initial_release: z.number().nonnegative().default(500),
  release_step: z.number().nonnegative().default(500),
  release_interval_hours: z.number().int().min(1).default(168),
  declared_unit: z.enum(["credit", "usd"]).default("credit"),
  provider_unit: z.enum(["credit", "usd"]).default("credit"),
}).strict();

const SweepKeysSchema = z.object({
  max_age_days: z.number().int().min(1).max(3650).default(90),
}).strict();

const ClassifyRouteSchema = z.object({
  classification: z.nativeEnum(DataClassification),
  is_public_cloud: z.boolean().default(false),
}).strict();

const ValidateArtifactSchema = z.object({
  artifact_path: z.string().min(1),
  accelerator_vendor: z.string().default("ascend_npu"),
  sha256_digest: z.string().min(1),
}).strict();

export function registerOrgAdminRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  requireAdminAuth: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>,
): void {
  app.post("/v1/org/workspaces", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = CreateWorkspaceSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    const ws = rt.workspace_admin.createWorkspace(parsed.data);
    return {
      workspace_id: ws.workspace_id,
      org_id: ws.org_id,
      name: ws.name,
      status: ws.status,
      allowed_inference_geos: [...ws.allowed_inference_geos].sort(),
    };
  });

  app.post<{ Params: { workspace_id: string } }>(
    "/v1/org/workspaces/:workspace_id/archive",
    { preHandler: [requireAdminAuth] },
    async (request, reply) => {
      const parsed = ArchiveWorkspaceSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      try {
        return rt.workspace_admin.archiveWorkspace(
          request.params.workspace_id,
          parsed.data.confirm_irreversible,
        );
      } catch (err) {
        if (err instanceof WorkspaceArchiveConfirmationError) {
          return reply.code(400).send({ detail: err.message });
        }
        return reply.code(404).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.put<{ Params: { workspace_id: string } }>(
    "/v1/org/workspaces/:workspace_id/geo-policy",
    { preHandler: [requireAdminAuth] },
    async (request, reply) => {
      const parsed = UpdateGeoPolicySchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      try {
        const ws = rt.workspace_admin.updateAllowedInferenceGeos(
          request.params.workspace_id,
          parsed.data.allowed_inference_geos,
        );
        return {
          workspace_id: ws.workspace_id,
          allowed_inference_geos: [...ws.allowed_inference_geos].sort(),
        };
      } catch (err) {
        return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.post<{ Params: { workspace_id: string } }>(
    "/v1/org/workspaces/:workspace_id/keys",
    { preHandler: [requireAdminAuth] },
    async (request, reply) => {
      const parsed = IssueKeySchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      try {
        const rec = rt.workspace_admin.issueWorkspaceKey({
          workspace_id: request.params.workspace_id,
          principal_id: parsed.data.principal_id,
          auth_kind: parsed.data.auth_kind,
        });
        return {
          key_id: rec.key_id,
          workspace_id: rec.workspace_id,
          auth_kind: rec.auth_kind,
          status: rec.status,
          created_at: rec.created_at.toISOString(),
        };
      } catch (err) {
        return reply.code(409).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.post("/v1/org/keys/sweep-stale", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = SweepKeysSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return rt.workspace_admin.sweepStaleApiKeys({ max_age_days: parsed.data.max_age_days });
  });

  app.post("/v1/org/quotas/fixed-release", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = RegisterFixedReleaseSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      const plan = rt.fixed_release_quotas.registerPlan({
        org_id: parsed.data.org_id,
        workspace_id: parsed.data.workspace_id,
        total_quota: Rational.of(BigInt(Math.round(parsed.data.total_quota * 100)), 100n),
        initial_release: Rational.of(BigInt(Math.round(parsed.data.initial_release * 100)), 100n),
        release_step: Rational.of(BigInt(Math.round(parsed.data.release_step * 100)), 100n),
        release_interval_hours: parsed.data.release_interval_hours,
        declared_unit: parsed.data.declared_unit,
        provider_unit: parsed.data.provider_unit,
      });
      return {
        plan_id: plan.plan_id,
        unit: plan.unit,
        total_quota: plan.total_quota.toString(),
        initial_release: plan.initial_release.toString(),
        release_step: plan.release_step.toString(),
        release_interval_hours: plan.release_interval_hours,
      };
    } catch (err) {
      if (err instanceof BillingUnitMismatchError) {
        return reply.code(400).send({ detail: err.message });
      }
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/v1/org/compliance/classify-route", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = ClassifyRouteSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      const dec = rt.classification_router.assertProviderAllowed(
        parsed.data.classification,
        parsed.data.is_public_cloud,
      );
      return dec;
    } catch (err) {
      if (err instanceof ComplianceViolationError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/v1/org/compliance/validate-artifact", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = ValidateArtifactSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      const art = rt.xinchuang_guard.validateModelArtifact(parsed.data.artifact_path, {
        accelerator_vendor: parsed.data.accelerator_vendor,
        sha256_digest: parsed.data.sha256_digest,
      });
      return { approved: true, ...art };
    } catch (err) {
      if (err instanceof ComplianceViolationError) {
        return reply.code(400).send({ detail: err.message });
      }
      throw err;
    }
  });
}
