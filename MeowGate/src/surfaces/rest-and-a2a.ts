/**
 * Stateless REST + SSE/JSONL Streaming + OAuth RFC 9728/8707 + A2A v1.0 Agent Card API.
 */

import {
  BearerAuthError,
  KillSwitchPayloadSchema,
  StandardKillSwitchLevel,
  isDevEnvironment,
  issueSignedBearerToken,
  makeBearerAdminPreHandler,
  resolveStrictEnvironment,
  timingSafeEqualStr,
  validateProductionSecret,
  verifySignedBearerToken,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { ZodError, z } from "zod";

import { DEFAULT_DEV_GATE_ADMIN_TOKEN, DEFAULT_DEV_GATE_HMAC_SECRET } from "../constants.js";
import { MeowGateError, TenantAccessDeniedError } from "../domain/errors.js";
import {
  FailMode,
  type Principal,
  ProviderName,
  RiskTier,
  createBatchItemRequest,
  createPrincipal,
} from "../domain/models.js";
import { MEOWGATE_VERSION } from "../version.js";
import { MeowGateSidecar } from "./sidecar-sdk.js";

export { DEFAULT_DEV_GATE_ADMIN_TOKEN, DEFAULT_DEV_GATE_HMAC_SECRET };

const RouteApiRequestSchema = z
  .object({
    text: z.string(),
    mime_type: z.string().optional().default("text/plain"),
  })
  .strict();

const ComplianceApiRequestSchema = z
  .object({
    document_text: z.string(),
    mime_type: z.string().optional().default("text/plain"),
  })
  .strict();

const GuardIngressApiRequestSchema = z
  .object({
    text: z.string(),
  })
  .strict();

const GuardActionApiRequestSchema = z
  .object({
    trusted_user_intent: z.string(),
    proposed_action: z.string(),
    proposed_args: z.record(z.string(), z.unknown()).optional().default({}),
    risk_tier: z.enum(RiskTier).nullable().optional().default(null),
    run_id: z.string().min(1).max(128).optional(),
  })
  .strict();

const JudgeApiRequestSchema = z
  .object({
    rubric: z.string(),
    candidate_output: z.string(),
    expected_reference: z.string().nullable().optional().default(null),
    trailing_cache_prefix: z.string().nullable().optional().default(null),
    stop_gate: z.boolean().optional().default(false),
    run_id: z.string().min(1).max(128).optional(),
  })
  .strict();

const BatchItemInputSchema = z
  .object({
    item_id: z.string(),
    payload: z.record(z.string(), z.unknown()),
    priority: z.number().int().min(0).max(2).optional().default(2),
    idempotency_key: z.string().nullable().optional().default(null),
  })
  .strict();

const SubmitBatchApiRequestSchema = z
  .object({
    batch_id: z.string(),
    provider: z.enum(ProviderName).optional().default(ProviderName.OPENAI),
    model: z.string().optional().default("fast-mini"),
    system_prompt: z
      .string()
      .optional()
      .default("Classify each enterprise ticket into strict JSON."),
    items: z.array(BatchItemInputSchema),
  })
  .strict();

const PipelineApiRequestSchema = z
  .object({
    text: z.string(),
    mime_type: z.string().optional().default("text/plain"),
    document_text: z.string().nullable().optional().default(null),
    decision_options: z.array(z.string()).nullable().optional().default(null),
    predicate: z.string().nullable().optional().default(null),
    rubric: z.string().nullable().optional().default(null),
    candidate_output: z.string().nullable().optional().default(null),
  })
  .strict();

const InlineCompleteApiRequestSchema = z
  .object({
    text: z.string().min(1).max(16_384).optional(),
    prefix: z.string().min(1).max(16_384).optional(),
    suffix: z.string().max(8_192).optional().default(""),
    mode: z.string().max(64).optional().default("general"),
    language: z.string().max(64).optional().default("text"),
    max_tokens: z.number().int().min(1).max(512).optional().default(128),
  })
  .strict()
  .refine((v) => Boolean((v.text ?? v.prefix ?? "").trim()), {
    message: "Either 'text' or 'prefix' must be non-empty.",
  });

const DecideApiRequestSchema = z
  .object({
    state_text: z.string(),
    options: z.array(z.string()).nullable().optional().default(null),
    predicate: z.string().nullable().optional().default(null),
    system_rubric: z.string().optional(),
    abstain_label: z.string().optional(),
    min_confidence: z.number().min(0).max(1).optional(),
    min_margin: z.number().min(0).max(1).optional(),
  })
  .strict();

const SAFE_ONLINE_RUN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

const OnlineBatchApiRequestSchema = z
  .object({
    run_id: z.string().regex(SAFE_ONLINE_RUN_ID_RE, "run_id must match ^[A-Za-z0-9_-]{1,128}$"),
    mode: z.enum(["route", "extract", "echo"]).optional().default("route"),
    items: z.array(BatchItemInputSchema).min(1).max(1000),
  })
  .strict();

const BatchAdviseApiRequestSchema = z
  .object({
    item_count: z.number().int().min(1),
    shared_prefix_tokens: z.number().int().min(0),
    per_item_dynamic_tokens: z.number().int().min(0),
    per_item_output_tokens: z.number().int().min(0),
    sla_hours: z.number().positive().optional().default(24.0),
  })
  .strict();

export function issueGateBearerToken(
  options: {
    secret?: string;
    tenantId?: string;
    userId?: string;
    roles?: readonly string[];
    scopes?: readonly string[];
    audience?: string;
    ttlSeconds?: number;
  } = {},
): string {
  return issueSignedBearerToken({
    secret: options.secret ?? DEFAULT_DEV_GATE_HMAC_SECRET,
    tenantId: options.tenantId ?? "tenant_default",
    userId: options.userId ?? "usr_default",
    roles: options.roles ?? ["engineer"],
    scopes: options.scopes ?? ["read", "write"],
    audience: options.audience ?? "meowgate",
    ttlSeconds: options.ttlSeconds ?? 3600,
  });
}

export class HttpAuthRejection extends Error {
  public readonly statusCode: number;
  public readonly detail: string;

  public constructor(statusCode: number, detail: string) {
    super(detail);
    this.name = "HttpAuthRejection";
    this.statusCode = statusCode;
    this.detail = detail;
  }
}

export function buildBearerVerifier(
  options: {
    hmacSecret?: string;
    expectedAudience?: string;
  } = {},
): (authorization: string | null | undefined, xAudience?: string | null) => Principal {
  const secret = options.hmacSecret ?? DEFAULT_DEV_GATE_HMAC_SECRET;
  const expectedAudience = options.expectedAudience ?? "meowgate";

  return (authorization: string | null | undefined, xAudience?: string | null): Principal => {
    if (xAudience !== undefined && xAudience !== null && xAudience !== expectedAudience) {
      throw new HttpAuthRejection(
        403,
        "RFC 8707 audience mismatch; token passthrough forbidden.",
      );
    }
    try {
      const claims = verifySignedBearerToken(authorization, {
        secret,
        expectedAudience,
      });
      return createPrincipal({
        tenant_id: claims.tenant_id,
        user_id: claims.user_id,
        roles: claims.roles,
        scopes: claims.scopes,
      });
    } catch (err) {
      if (err instanceof BearerAuthError) {
        throw new HttpAuthRejection(err.statusCode, err.code);
      }
      throw new HttpAuthRejection(401, "AUTH_INVALID");
    }
  };
}

export function resolveGateHmacSecret(
  explicitSecret?: string | null,
  env: NodeJS.ProcessEnv = process.env,
): string {
  if (typeof explicitSecret === "string") {
    return explicitSecret;
  }
  const gateEnv = env["MEOWGATE_HMAC_SECRET"];
  if (typeof gateEnv === "string" && gateEnv.trim().length > 0) {
    return gateEnv;
  }
  const sharedEnv = env["MEOW_HMAC_SECRET"];
  if (typeof sharedEnv === "string" && sharedEnv.trim().length > 0) {
    return sharedEnv;
  }
  if (gateEnv !== undefined) {
    return gateEnv;
  }
  if (sharedEnv !== undefined) {
    return sharedEnv;
  }
  return DEFAULT_DEV_GATE_HMAC_SECRET;
}

export function verifyBearerPrincipal(
  authorization: string | null | undefined,
  xAudience?: string | null,
): Principal {
  const secret = resolveGateHmacSecret();
  return buildBearerVerifier({ hmacSecret: secret })(authorization, xAudience);
}

function headerStr(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | null {
  const raw = headers[name.toLowerCase()];
  if (typeof raw === "string") return raw;
  if (Array.isArray(raw) && raw.length > 0) return raw[0] ?? null;
  return null;
}

export function resolveGateEnvironment(
  explicitEnv?: string | null,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return resolveStrictEnvironment("MEOWGATE", env, {
    explicitEnvironment: explicitEnv ?? null,
    fallbackToMeow: true,
  });
}

export function registerGateRestRoutes(
  app: FastifyInstance,
  sidecar: MeowGateSidecar,
  options: {
    maxBodyBytes?: number;
    authHmacSecret?: string | null;
    adminBearerToken?: string | null;
    metricsBearerToken?: string | null;
    environment?: string | null;
  } = {},
): void {
  const maxBodyBytes = options.maxBodyBytes ?? 2_000_000;
  const resolvedEnv = resolveGateEnvironment(options.environment);
  const resolvedSecret = resolveGateHmacSecret(options.authHmacSecret);
  const resolvedAdminToken =
    options.adminBearerToken ??
    process.env["MEOWGATE_ADMIN_TOKEN"] ??
    DEFAULT_DEV_GATE_ADMIN_TOKEN;
  const resolvedMetricsToken =
    options.metricsBearerToken !== undefined && options.metricsBearerToken !== null
      ? options.metricsBearerToken.trim()
      : (process.env["MEOW_METRICS_BEARER_TOKEN"] ?? "").trim();

  validateProductionSecret(resolvedSecret, {
    fieldName: "MEOWGATE_HMAC_SECRET",
    environment: resolvedEnv,
  });
  validateProductionSecret(resolvedAdminToken, {
    fieldName: "MEOWGATE_ADMIN_TOKEN",
    environment: resolvedEnv,
    minLength: 24,
  });

  const verifyAuth = buildBearerVerifier({ hmacSecret: resolvedSecret });
  const adminPreHandler = makeBearerAdminPreHandler({
    adminToken: resolvedAdminToken,
    hmacSecret: resolvedSecret,
    expectedAudience: "meowgate",
  });

  const authenticate = (request: FastifyRequest): Principal =>
    verifyAuth(
      headerStr(request.headers, "authorization"),
      headerStr(request.headers, "x-audience"),
    );

  const checkBodyLimit = (request: FastifyRequest, reply: FastifyReply): boolean => {
    const rawLen = headerStr(request.headers, "content-length");
    if (rawLen !== null && /^\d+$/.test(rawLen) && Number(rawLen) > maxBodyBytes) {
      void reply.code(413).send({
        detail: `Payload exceeds Pre-Body limit (${maxBodyBytes} bytes).`,
      });
      return false;
    }
    return true;
  };

  const healthHandler = async (): Promise<Record<string, unknown>> => {
    const ksLevel = sidecar.kill_switch.level;
    return {
      status: "ok",
      service: "MeowGate",
      kill_switch: ksLevel,
      kill_switch_level: ksLevel,
      kill_switch_detail: {
        level: ksLevel,
        global_kill: sidecar.kill_switch.global_kill,
        shed_lanes: [...sidecar.kill_switch.shed_lanes].sort(),
        shed_tools: [...sidecar.kill_switch.shed_tools].sort(),
        force_human_fallback: sidecar.kill_switch.force_human_fallback,
      },
      release_bundle: sidecar.releaseBundle(),
    };
  };

  app.get("/healthz", healthHandler);
  app.get("/v1/health", healthHandler);

  app.get("/readyz", async (_request: FastifyRequest, reply: FastifyReply) => {
    const ksLevel = sidecar.kill_switch.level;
    const budgetGlobalBlocked = sidecar.gateway.budget.isGlobalBlocked();
    const ready = !sidecar.kill_switch.global_kill && !budgetGlobalBlocked;
    const payload = {
      status: ready ? "ready" : "draining",
      ready,
      service: "MeowGate",
      kill_switch: ksLevel,
      budget_global_blocked: budgetGlobalBlocked,
    };
    if (!ready) {
      return reply.code(503).send(payload);
    }
    return payload;
  });

  app.post(
    "/v1/admin/kill-switch",
    { preHandler: [adminPreHandler] },
    async (request: FastifyRequest, reply: FastifyReply) => {
      const parsed = KillSwitchPayloadSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const body = parsed.data;
      let resolved: StandardKillSwitchLevel;
      try {
        resolved = sidecar.kill_switch.applyStandard({
          level: body.level,
          active: body.active,
          reason: body.reason,
          updatedBy: body.updated_by,
          shedLanes: body.shed_lanes,
          shedTools: body.shed_tools,
        });
      } catch (err) {
        return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
      }
      return {
        ok: true,
        service: "MeowGate",
        level: resolved,
        active: resolved !== StandardKillSwitchLevel.NORMAL,
        reason: body.reason || `set_${resolved}`,
        global_kill: sidecar.kill_switch.global_kill,
        shed_lanes: [...sidecar.kill_switch.shed_lanes].sort(),
        shed_tools: [...sidecar.kill_switch.shed_tools].sort(),
        force_human_fallback: sidecar.kill_switch.force_human_fallback,
      };
    },
  );

  app.get("/.well-known/oauth-protected-resource", async () => ({
    resource: "meowgate",
    authorization_servers: ["https://auth.internal.example"],
    scopes_supported: ["read", "write", "batch", "judge"],
    token_passthrough_allowed: false,
  }));

  app.get("/.well-known/agent-card.json", async () => ({
    name: "MeowGate",
    version: MEOWGATE_VERSION,
    protocol: "a2a/1.0",
    capabilities: [
      "pre_router",
      "structured_extraction",
      "zero_llm_compliance",
      "blind_gatekeeper",
      "cheap_judge",
      "batch_50pct",
    ],
    authentication: { schemes: ["Bearer"], credentials_location: "header_only" },
  }));

  app.post("/v1/route", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = RouteApiRequestSchema.parse(request.body);
    try {
      const [dec, childTp] = await sidecar.preRoute({
        text: body.text,
        principal,
        mimeType: body.mime_type,
        traceparent: headerStr(request.headers, "traceparent"),
      });
      reply.header("traceparent", childTp);
      return dec;
    } catch (err) {
      if (err instanceof MeowGateError) {
        return reply.code(err.status_code ?? 400).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/v1/extract/compliance", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = ComplianceApiRequestSchema.parse(request.body);
    try {
      const [out, childTp] = await sidecar.extractAndCheckCompliance({
        documentText: body.document_text,
        principal,
        mimeType: body.mime_type,
        traceparent: headerStr(request.headers, "traceparent"),
      });
      reply.header("traceparent", childTp);
      return out;
    } catch (err) {
      if (err instanceof MeowGateError) {
        return reply.code(err.status_code ?? 400).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/v1/inline/complete", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = InlineCompleteApiRequestSchema.parse(request.body);
    const inputText = (body.text ?? body.prefix ?? "").trim();
    const [dec, childTp] = await sidecar.preRoute({
      text: inputText,
      principal,
      mimeType: "text/plain",
      traceparent: headerStr(request.headers, "traceparent"),
    });
    const directAnswer =
      dec.direct_payload && typeof dec.direct_payload["answer"] === "string"
        ? dec.direct_payload["answer"]
        : "";
    const suggestion = directAnswer || "";
    reply.header("traceparent", childTp);
    return {
      suggestion,
      completion: suggestion,
      source: suggestion ? "meowgate_direct" : "meowgate_route",
      target: dec.target,
      stage_resolved: dec.stage_resolved,
      category: dec.category,
      calibrated_confidence: dec.calibrated_confidence,
      route_decision: dec,
    };
  });

  app.post("/v1/guard/ingress", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = GuardIngressApiRequestSchema.parse(request.body);
    const [verdict, childTp] = await sidecar.guardIngress({
      text: body.text,
      principal,
      failMode: FailMode.CLOSED,
      traceparent: headerStr(request.headers, "traceparent"),
    });
    reply.header("traceparent", childTp);
    return verdict;
  });

  app.post("/v1/guard/action", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = GuardActionApiRequestSchema.parse(request.body);
    const [verdict, childTp] = await sidecar.guardActionBlind({
      trustedUserIntent: body.trusted_user_intent,
      proposedAction: body.proposed_action,
      proposedArgs: body.proposed_args,
      principal,
      riskTier: body.risk_tier,
      failMode: FailMode.CLOSED,
      runId: body.run_id,
      traceparent: headerStr(request.headers, "traceparent"),
    });
    reply.header("traceparent", childTp);
    return verdict;
  });

  app.post("/v1/judge", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = JudgeApiRequestSchema.parse(request.body);
    const [verdict, childTp] = await sidecar.judgeOutput({
      rubric: body.rubric,
      candidateOutput: body.candidate_output,
      principal,
      expectedReference: body.expected_reference,
      trailingCachePrefix: body.trailing_cache_prefix,
      stopGate: body.stop_gate,
      runId: body.run_id,
      traceparent: headerStr(request.headers, "traceparent"),
    });
    reply.header("traceparent", childTp);
    return verdict;
  });

  app.post("/v1/pipeline", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = PipelineApiRequestSchema.parse(request.body);
    const [report, childTp] = await sidecar.runPipeline({
      text: body.text,
      principal,
      mimeType: body.mime_type,
      documentText: body.document_text,
      decisionOptions: body.decision_options,
      predicate: body.predicate,
      rubric: body.rubric,
      candidateOutput: body.candidate_output,
      failMode: FailMode.CLOSED,
      traceparent: headerStr(request.headers, "traceparent"),
    });
    reply.header("traceparent", childTp);
    return report;
  });

  app.post("/v1/decide", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = DecideApiRequestSchema.parse(request.body);
    const [verdict, childTp] = await sidecar.decideSystem1({
      stateText: body.state_text,
      principal,
      options: body.options,
      predicate: body.predicate,
      systemRubric: body.system_rubric,
      abstainLabel: body.abstain_label,
      minConfidence: body.min_confidence,
      minMargin: body.min_margin,
      traceparent: headerStr(request.headers, "traceparent"),
    });
    reply.header("traceparent", childTp);
    return verdict;
  });

  app.post("/v1/batches/online", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = OnlineBatchApiRequestSchema.parse(request.body);
    const items = body.items.map((it) => createBatchItemRequest(it));
    const report = await sidecar.runOnlineBatch({
      runId: body.run_id,
      tenantId: principal.tenant_id,
      items,
      workerFn: async (item) => {
        if (body.mode === "extract") {
          const docText = String(item.payload["document_text"] ?? item.payload["text"] ?? "");
          const [out] = await sidecar.extractAndCheckCompliance({
            documentText: docText,
            principal,
          });
          return out;
        }
        if (body.mode === "route") {
          const text = String(item.payload["text"] ?? JSON.stringify(item.payload));
          const [dec] = await sidecar.preRoute({ text, principal });
          return { decision: dec };
        }
        return { item_id: item.item_id, payload: item.payload };
      },
    });
    return report;
  });

  app.post("/v1/batches/advise", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    authenticate(request);
    const body = BatchAdviseApiRequestSchema.parse(request.body);
    const rec = MeowGateSidecar.adviseBatchVsCached({
      itemCount: body.item_count,
      sharedPrefixTokens: body.shared_prefix_tokens,
      perItemDynamicTokens: body.per_item_dynamic_tokens,
      perItemOutputTokens: body.per_item_output_tokens,
      slaHours: body.sla_hours,
    });
    return {
      recommended_track: rec.recommended_track,
      online_cached_usd: rec.online_cached_usd.toString(),
      offline_batch_usd: rec.offline_batch_usd.toString(),
      reason: rec.reason,
    };
  });

  app.post("/v1/batches", async (request: FastifyRequest, reply: FastifyReply) => {
    if (!checkBodyLimit(request, reply)) return reply;
    const principal = authenticate(request);
    const body = SubmitBatchApiRequestSchema.parse(request.body);
    const items = body.items.map((it) => createBatchItemRequest(it));
    const rec = await sidecar.submitOfflineBatch({
      provider: body.provider,
      batchId: body.batch_id,
      model: body.model,
      items,
      systemPrompt: body.system_prompt,
      tenantId: principal.tenant_id,
    });
    return reply.code(202).send(rec);
  });

  app.get<{ Params: { provider: string; batch_id: string } }>(
    "/v1/batches/:provider/:batch_id/stream",
    async (request, reply) => {
      const principal = authenticate(request);
      const parsedProv = z.enum(ProviderName).safeParse(request.params.provider);
      if (!parsedProv.success) {
        return reply.code(422).send({ detail: `Invalid provider '${request.params.provider}'.` });
      }
      const batchId = request.params.batch_id;
      let results;
      try {
        results = await sidecar.getOfflineBatchResults({
          provider: parsedProv.data,
          batchId,
          tenantId: principal.tenant_id,
        });
      } catch (err) {
        if (
          err instanceof TenantAccessDeniedError ||
          (err instanceof Error && err.message.startsWith("Unknown batch_id"))
        ) {
          return reply.code(404).send({ detail: `Batch '${batchId}' not found.` });
        }
        throw err;
      }
      const ndjson = results.map((item) => `${JSON.stringify(item)}\n`).join("");
      return reply
        .header("X-Accel-Buffering", "no")
        .header("Cache-Control", "no-cache")
        .type("application/x-ndjson")
        .send(ndjson);
    },
  );

  const requireMetricsAuth = !isDevEnvironment(resolvedEnv) || Boolean(resolvedMetricsToken);
  app.get("/v1/metrics", async (request: FastifyRequest, reply: FastifyReply) => {
    if (requireMetricsAuth) {
      const auth = headerStr(request.headers, "authorization") ?? "";
      if (!auth.startsWith("Bearer ")) {
        return reply.code(401).send({ detail: "METRICS_BEARER_TOKEN_REQUIRED" });
      }
      const provided = auth.slice(7).trim();
      const matchesMetrics = Boolean(
        resolvedMetricsToken && timingSafeEqualStr(provided, resolvedMetricsToken),
      );
      const matchesAdmin = Boolean(
        resolvedAdminToken && timingSafeEqualStr(provided, resolvedAdminToken),
      );
      if (!matchesMetrics && !matchesAdmin) {
        try {
          const claims = verifySignedBearerToken(auth, {
            secret: resolvedSecret,
            expectedAudience: "meowgate",
          });
          if (!claims.roles.includes("admin")) {
            return reply.code(403).send({ detail: "ADMIN_OR_METRICS_TOKEN_REQUIRED" });
          }
        } catch {
          return reply.code(403).send({ detail: "INVALID_METRICS_BEARER_TOKEN" });
        }
      }
    }
    return {
      unit_economics: sidecar.telemetry.unitEconomicsSnapshot(),
      l1_cache: {
        hits: sidecar.gateway.l1_cache.hits,
        misses: sidecar.gateway.l1_cache.misses,
      },
      degradation_level: sidecar.degradation_controller.effective_level,
      early_degradation: sidecar.telemetry.earlyDegradationSnapshot().toDict(),
    };
  });

  app.setErrorHandler((err: unknown, _request: FastifyRequest, reply: FastifyReply) => {
    if (err instanceof HttpAuthRejection) {
      return reply.code(err.statusCode).send({ detail: err.detail });
    }
    if (err instanceof MeowGateError) {
      return reply.code(err.status_code ?? 400).send({ detail: err.message });
    }
    if (err instanceof ZodError) {
      return reply.code(422).send({ detail: err.issues });
    }
    const fErr = err as { statusCode?: number; code?: string; message?: string };
    if (fErr?.code === "FST_ERR_CTP_BODY_TOO_LARGE" || fErr?.statusCode === 413) {
      return reply.code(413).send({
        detail: `Payload exceeds Pre-Body limit (${maxBodyBytes} bytes).`,
      });
    }
    if (typeof fErr?.statusCode === "number" && fErr.statusCode >= 400 && fErr.statusCode < 500) {
      return reply.code(fErr.statusCode).send({ detail: fErr.message ?? "Bad request." });
    }
    return reply.code(500).send({ detail: "Internal server error." });
  });
}
