/**
 * Fastify v5 Multi-Harness Unified Control Plane (:8040).
 *
 * Exposes:
 * - `GET  /healthz`                                   (probed by MeowConsole Ops Panel)
 * - `GET  /readyz`                                    (readiness probe)
 * - `GET  /metrics`                                   (Prometheus text 0.0.4 via @meowai/core)
 * - `POST /v1/sessions`                               (launch any of 7 HarnessV1 adapters in zero-cred sandbox)
 * - `GET  /v1/sessions`                               (list hosted sessions across harnesses)
 * - `GET  /v1/sessions/:session_id/history`           (cursor-based `doReadHistory`)
 * - `GET  /v1/sessions/:session_id/stream`            (AG-UI 1.0 SSE stream for MeowConsole)
 * - `POST /v1/sessions/:session_id/prompt`            (execute turn with 2-phase Rational reservation)
 * - `POST /v1/sessions/:session_id/suspend`           (750s Serverless slice freeze cursor)
 * - `POST /v1/sessions/:session_id/approve`           (8-state HMAC + Ed25519 Dual-Authority HITL settlement)
 * - `POST /v1/sessions/:session_id/abort`             (destroy gateway-owned sandbox & revoke bindings)
 * - `POST /v1/scim/users/:principal_id/offboard`      (SCIM 2.0 instant offboarding kill!)
 * - `GET  /v1/billing/chargeback`                     (7-dim LLM + Sandbox TCO FinOps report)
 * - `GET  /v1/audit/soc2-evidence`                    (Dual-track tamper-evident SOC2/ISO27001 bundle)
 * - `POST /v1/admin/kill-switch`                      (3-level Kill Switch matching MeowConsole protocol)
 * - `POST /v1/eval/benchmark`                         (Cross-(Model, Harness) pass^k benchmark gate)
 * - `ALL  /mcp`                                       (Stateless MCP Streamable HTTP with Bearer auth)
 */

import {
  BearerAuthError,
  BudgetExceededError,
  buildWebRequestFromFastify,
  escapeSseData,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  KillSwitchPayloadSchema,
  makeBearerAdminPreHandler,
  normalizeKillSwitchLevel,
  registerMcpBearerAuthHook,
  registerStreamingBodyLimitHook,
  resolveAllowedHosts,
  sseResponseHeaders,
  StandardKillSwitchLevel,
  timingSafeEqualStr,
  UnpricedModelError,
  verifySignedBearerToken,
  writeWebResponseToFastify,
} from "@meowai/core";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z } from "zod";

import { HubSettings } from "../config.js";
import { CrossHarnessBenchmarkRunner } from "../evaluation/benchmark.js";
import { AuthzDeniedError } from "../governance/auth-scim.js";
import { HarnessCapabilityError } from "../harnesses/base.js";
import { ServiceDrainingError } from "../lifecycle.js";
import { registerTraceparentHook } from "../observability/otel-pipeline.js";
import {
  HarnessKind,
  KillSwitchLevel,
  SandboxBackendKind,
  UnifiedPermissionTier,
} from "../models.js";
import { HostedSessionNotFoundError, MeowHubRuntime } from "../runtime.js";
import { VERSION } from "../version.js";
import { registerA2aRoutes } from "./a2a-router.js";
import { registerAtomicRoutes } from "./atomic-router.js";
import { registerHostingRoutes } from "./hosting-router.js";
import { registerInvocationsRoutes } from "./invocations-host.js";
import { registerMcpGatewayRoutes } from "./mcp-gateway-router.js";
import { registerModelGatewayRoutes } from "./model-gateway-router.js";
import { registerObservabilityRoutes } from "./observability-router.js";
import { registerOrgAdminRoutes } from "./org-admin-router.js";
import { registerReleaseRoutes } from "./release-router.js";
import { buildMcpServer, type HubCallerPrincipal } from "./mcp-server.js";
import {
  buildOauthProtectedResourceMetadata,
  type NorthboundAuthContext,
  registerCredentialLocationGuardHook,
  registerNorthboundSecurityHeadersHook,
} from "./northbound-guards.js";
import { registerResponsesRoutes } from "./responses-host.js";
import {
  registerTriggersAsyncRoutes,
  type WebhookDeliveryHook,
} from "./triggers-async.js";

const CreateHostedSessionRequestSchema = z.object({
  principal_id: z.string().optional(),
  org_id: z.string().optional(),
  team_id: z.string().optional(),
  project_id: z.string().default("default-project"),
  app_id: z.string().default("default-app"),
  workspace_id: z.string().default("ws-default"),
  harness_kind: z.enum(HarnessKind).default(HarnessKind.CLAUDE_CODE),
  permission_tier: z.enum(UnifiedPermissionTier).default(UnifiedPermissionTier.STRICT_ASK),
  model_id: z.string().default(""),
  sandbox_backend: z.enum(SandboxBackendKind).optional(),
  prompt: z.string().nullable().optional(),
  query: z.string().nullable().optional(),
  conversation_id: z.string().nullable().optional(),
  hot_switch_from_harness: z.enum(HarnessKind).nullable().optional(),
});

const PromptRequestSchema = z.object({
  prompt: z.string(),
  trigger_prod_release_approval: z.boolean().default(false),
});

const ApproveHitlRequestSchema = z.object({
  ticket_id: z.string(),
  decision: z.enum(["approved", "rejected"]),
  hmac_signature: z.string(),
  presented_args: z.record(z.string(), z.unknown()).nullable().optional(),
});

const BenchmarkRequestSchema = z.object({
  trials: z.number().int().min(1).max(10).default(3),
});

const HUB_KS_MAP: Readonly<Record<StandardKillSwitchLevel, KillSwitchLevel>> = {
  [StandardKillSwitchLevel.NORMAL]: KillSwitchLevel.NORMAL,
  [StandardKillSwitchLevel.DEGRADED_READ_ONLY]: KillSwitchLevel.DEGRADED_READ_ONLY,
  [StandardKillSwitchLevel.TOOL_SHEDDING]: KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX,
  [StandardKillSwitchLevel.GLOBAL_KILL]: KillSwitchLevel.GLOBAL_KILL,
};

export interface MeowHubControlApp extends FastifyInstance {
  runtime: MeowHubRuntime;
}

export interface CreateControlAppOptions {
  rateLimitRpm?: number | null;
  allowedHosts?: readonly string[] | null;
  webhookDeliveryHook?: WebhookDeliveryHook | null;
}

function extractHostName(rawHost: string | undefined): string {
  if (typeof rawHost !== "string") return "";
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1) return "";
    const rest = trimmed.slice(closeIdx + 1);
    if (rest !== "" && !/^:\d+$/.test(rest)) return "";
    return trimmed.slice(1, closeIdx);
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx === 0) return "";
  return (colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx)).replace(/\.+$/, "");
}

function authenticateBearerHeader(
  rt: MeowHubRuntime,
  authHeader: string | null,
): HubCallerPrincipal {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", {
      statusCode: 401,
    });
  }
  const raw = authHeader.slice(7).trim();
  if (!raw) {
    throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Empty Bearer token", {
      statusCode: 401,
    });
  }

  // 1. Static admin Bearer token
  if (rt.settings.admin_bearer_token && timingSafeEqualStr(raw, rt.settings.admin_bearer_token)) {
    return {
      principal_id: "usr_lead_eng",
      org_id: "org-default",
      team_id: "platform-team",
      roles: ["admin", "approver"],
      is_admin: true,
      auth_scheme: "admin_bearer",
    };
  }

  // 2. Virtual Key (`mh_vk_...` or any issued key)
  try {
    const principal = rt.identity.authenticateVirtualKey(raw);
    const roles: string[] = [];
    if (principal.capabilities.includes("ops.kill_switch.write")) {
      roles.push("admin");
    }
    if (principal.capabilities.includes("harness.approval.resolve")) {
      roles.push("approver");
    }
    return {
      principal_id: principal.principal_id,
      org_id: principal.org_id,
      team_id: principal.team_id,
      roles,
      is_admin: roles.includes("admin"),
      auth_scheme: "virtual_key",
    };
  } catch (err) {
    if (err instanceof AuthzDeniedError && err.message !== "INVALID_VIRTUAL_KEY") {
      throw new BearerAuthError(err.message, `Virtual key rejected: ${err.message}`, {
        statusCode: 401,
      });
    }
  }

  // 3. Signed `v1.*` Bearer token (`aud: "meowhub"`)
  const claims = verifySignedBearerToken(authHeader, {
    secret: rt.settings.hmac_signing_secret,
    expectedAudience: "meowhub",
  });
  const principalRec = rt.identity.getPrincipal(claims.user_id);
  if (principalRec?.disabled) {
    throw new BearerAuthError("PRINCIPAL_DISABLED_TOMBSTONE", "Principal is disabled", {
      statusCode: 401,
    });
  }
  const roles = [...claims.roles];
  const isAdmin = roles.some((r) => r.trim().toLowerCase() === "admin");
  return {
    principal_id: claims.user_id,
    org_id: claims.tenant_id,
    team_id: principalRec?.team_id ?? null,
    roles,
    is_admin: isAdmin,
    auth_scheme: "signed_bearer",
  };
}

function hasApproverRole(caller: HubCallerPrincipal): boolean {
  return (
    caller.is_admin ||
    caller.roles.some((r) => {
      const norm = r.trim().toLowerCase();
      return norm === "admin" || norm === "approver";
    })
  );
}

async function handleStatelessHubMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  rt: MeowHubRuntime,
): Promise<unknown> {
  const caller = getMcpAuthPrincipal<HubCallerPrincipal>(request);
  if (!caller) {
    return reply
      .code(401)
      .header("WWW-Authenticate", 'Bearer resource_metadata="/.well-known/oauth-protected-resource"')
      .send({ error: "AUTH_CONTEXT_MISSING", message: "Verified MCP principal required." });
  }
  const perReqServer = buildMcpServer(rt, caller);
  const transport = new WebStandardStreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  await perReqServer.connect(transport);
  try {
    const webReq = buildWebRequestFromFastify(request);
    const webResp = await transport.handleRequest(webReq);
    return await writeWebResponseToFastify(reply, webResp);
  } finally {
    await transport.close();
    await perReqServer.close();
  }
}

export function createControlApp(
  runtime?: MeowHubRuntime | null,
  options: CreateControlAppOptions = {},
): MeowHubControlApp {
  const rt = runtime ?? new MeowHubRuntime(new HubSettings());
  const ownsRuntime = !runtime;

  const app = Fastify({ logger: false }) as unknown as MeowHubControlApp;
  app.decorate("runtime", rt);

  // 1. Traceparent FIRST so 400/403/413/429 responses always echo W3C traceparent
  registerTraceparentHook(app);

  // 2. Explicit CORS allowlist BEFORE rate-limit/body-limit/guards so OPTIONS preflight
  //    never consumes rate-limit quota and 400/413/429 responses preserve CORS headers
  const normalizedCorsOrigins = new Set(
    rt.settings.cors_allowed_origins.map((o) => o.trim().toLowerCase().replace(/\/+$/, "")),
  );
  const allowWildcardOrigin =
    !rt.settings.cors_allow_credentials && normalizedCorsOrigins.has("*");
  app.addHook("onRequest", async (request, reply) => {
    const rawOrigin =
      typeof request.headers["origin"] === "string" ? request.headers["origin"] : null;
    const normOrigin = rawOrigin ? rawOrigin.trim().toLowerCase().replace(/\/+$/, "") : "";
    if (rawOrigin && (allowWildcardOrigin || (normOrigin && normalizedCorsOrigins.has(normOrigin)))) {
      if (allowWildcardOrigin) {
        reply.header("Access-Control-Allow-Origin", "*");
      } else {
        reply.header("Access-Control-Allow-Origin", rawOrigin.trim());
        reply.header("Vary", "Origin");
      }
      if (rt.settings.cors_allow_credentials) {
        reply.header("Access-Control-Allow-Credentials", "true");
      }
      reply.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
      reply.header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, X-Org-Id, X-Audience, X-Request-ID, Last-Event-ID, traceparent, Mcp-Session-Id",
      );
      if (request.method === "OPTIONS") {
        return reply.code(204).send();
      }
    }
    return undefined;
  });

  registerStreamingBodyLimitHook(app, {
    maxBodyBytes: rt.settings.max_request_body_bytes,
  });
  registerCredentialLocationGuardHook(app);
  registerNorthboundSecurityHeadersHook(app);

  const allowedHosts = resolveAllowedHosts(rt.settings.service_name, {
    extraHosts: ["meowhub", ...(options.allowedHosts ?? [])],
    envVars: ["MEOWHUB_ALLOWED_HOSTS", "MEOW_ALLOWED_HOSTS"],
  });

  // 3. Fail-closed Host & Origin allowlist guard (anti-DNS-rebinding), exempting ONLY K8s /healthz & /readyz
  app.addHook("onRequest", async (request, reply) => {
    const pathOnly = (request.url ?? "").split("?", 1)[0];
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (pathOnly === "/healthz" || pathOnly === "/readyz")
    ) {
      return undefined;
    }
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : "";
    const hostName = extractHostName(rawHost);
    if (!hostName || !allowedHosts.has(hostName)) {
      return reply.code(403).send({ detail: "UNTRUSTED_HOST_HEADER" });
    }
    const rawOrigin = request.headers["origin"];
    if (typeof rawOrigin === "string") {
      const cleanedOrigin = rawOrigin.trim().toLowerCase().replace(/\/+$/, "");
      let originOk =
        allowWildcardOrigin ||
        Boolean(cleanedOrigin && cleanedOrigin !== "null" && normalizedCorsOrigins.has(cleanedOrigin));
      if (!originOk && cleanedOrigin && cleanedOrigin !== "null") {
        try {
          const parsedUrl = new URL(cleanedOrigin);
          const oHost = parsedUrl.hostname.toLowerCase().replace(/\.+$/, "");
          originOk =
            (parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:") &&
            allowedHosts.has(oHost);
        } catch {
          originOk = false;
        }
      }
      if (!originOk) {
        return reply.code(403).send({ detail: "DNS_REBINDING_ORIGIN_BLOCKED" });
      }
    }
    return undefined;
  });

  const staticAdminCheck = makeBearerAdminPreHandler({
    adminToken: rt.settings.admin_bearer_token,
  });
  const requireAdmin = async (request: FastifyRequest, reply: FastifyReply): Promise<unknown> => {
    const rawAuth =
      typeof request.headers["authorization"] === "string"
        ? request.headers["authorization"].trim()
        : "";
    if (rawAuth.startsWith("Bearer v1.") || rawAuth.startsWith("Bearer mh_vk_")) {
      try {
        const caller = authenticateBearerHeader(rt, rawAuth);
        if (!caller.is_admin) {
          return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
        }
        return undefined;
      } catch (err) {
        const status =
          err instanceof BearerAuthError && (err.statusCode === 401 || err.statusCode === 403)
            ? err.statusCode
            : 403;
        return reply
          .code(status)
          .send({ detail: err instanceof BearerAuthError ? err.code : "ADMIN_TOKEN_INVALID" });
      }
    }
    return staticAdminCheck(request, reply);
  };

  const requestPrincipals = new WeakMap<FastifyRequest, HubCallerPrincipal>();
  const requireApiAuth = async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const rawAuth =
      typeof request.headers["authorization"] === "string"
        ? request.headers["authorization"]
        : null;
    try {
      const caller = authenticateBearerHeader(rt, rawAuth);
      requestPrincipals.set(request, caller);
    } catch (err) {
      const status =
        err instanceof BearerAuthError && (err.statusCode === 401 || err.statusCode === 403)
          ? err.statusCode
          : 401;
      const code = err instanceof BearerAuthError ? err.code : "AUTH_INVALID";
      reply
        .code(status)
        .header("WWW-Authenticate", "Bearer")
        .header("Cache-Control", "private, no-store")
        .send({ detail: code });
      return reply;
    }
  };

  const hasCapability = (caller: HubCallerPrincipal, capability: string): boolean => {
    if (caller.is_admin) return true;
    const principal = rt.identity.getPrincipal(caller.principal_id);
    if (principal && !principal.disabled && principal.capabilities.includes(capability)) {
      return true;
    }
    return false;
  };

  const getCaller = (request: FastifyRequest): HubCallerPrincipal => {
    const caller = requestPrincipals.get(request);
    if (!caller) {
      throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Missing verified caller context", {
        statusCode: 401,
      });
    }
    return caller;
  };

  const verifyMcpBearer = (auth: string | null): HubCallerPrincipal =>
    authenticateBearerHeader(rt, auth);

  const trustedProxiesSet =
    rt.settings.trusted_proxies.length > 0 ? new Set(rt.settings.trusted_proxies) : null;

  installStandardHttpGovernance(app, {
    serviceName: rt.settings.service_name,
    environment: rt.settings.environment,
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: rt.settings.redis_url,
    killSwitchProvider: () => rt.kill_switch.state.level,
    trustedProxies: trustedProxiesSet,
  });

  registerMcpBearerAuthHook(app, {
    verifier: verifyMcpBearer,
    requireAuth: true,
  });

  app.get("/.well-known/oauth-protected-resource", async () => {
    // Align RFC 9728 `resource` directly with RFC 8707 `aud` ("meowhub")
    return buildOauthProtectedResourceMetadata({
      serviceName: rt.settings.service_name,
      resourceUrl: "meowhub",
    });
  });

  app.get<{ Querystring: { check?: string } }>("/health", async (request, reply) => {
    const isKillGlobal = rt.kill_switch.state.level === KillSwitchLevel.GLOBAL_KILL;
    const isDraining = rt.shutdown.isDraining;
    const ready = !isKillGlobal && !isDraining;
    const reason = isDraining
      ? `draining:${rt.shutdown.drainReason}`
      : isKillGlobal
        ? "kill_switch_global_kill"
        : "ready";
    const payload = {
      status: ready ? "ok" : "degraded",
      liveness: "ok",
      readiness: ready ? "ready" : "not_ready",
      ready,
      draining: isDraining,
      reason,
      inflight: {
        streams: rt.shutdown.activeStreams,
        turns: rt.shutdown.activeTurns,
        total: rt.shutdown.totalInflight,
      },
      service: rt.settings.service_name,
      version: VERSION,
      port: rt.settings.control_port,
      state_backend: rt.state_store.backendName,
    };
    const check = (request.query.check ?? "").trim().toLowerCase();
    if (check === "readiness" && !ready) {
      return reply.code(503).send(payload);
    }
    return payload;
  });

  app.get("/healthz", async () => {
    const bundle = rt.buildReleaseBundle();
    return {
      status: "ok",
      service: rt.settings.service_name,
      version: VERSION,
      profile: rt.settings.profile,
      draining: rt.shutdown.isDraining,
      egress_proxy_port: rt.settings.egress_proxy_port,
      kill_switch: rt.kill_switch.state.level,
      zero_data_retention: rt.settings.zero_data_retention,
      inference_geo: rt.settings.inference_geo,
      supported_harnesses: Object.values(HarnessKind),
      siblings: rt.mcp_gateway.siblingUrls(),
      release_bundle: bundle,
    };
  });

  app.get("/readyz", async (_request, reply) => {
    if (rt.shutdown.isDraining) {
      return reply.code(503).send({
        status: "not_ready",
        ready: false,
        draining: true,
        reason: `draining:${rt.shutdown.drainReason}`,
        inflight: rt.shutdown.totalInflight,
        service: rt.settings.service_name,
        version: VERSION,
        kill_switch: rt.kill_switch.state.level,
      });
    }
    if (rt.kill_switch.state.level === KillSwitchLevel.GLOBAL_KILL) {
      return reply.code(503).send({
        status: "not_ready",
        ready: false,
        draining: false,
        reason: "kill_switch_global_kill",
        service: rt.settings.service_name,
        version: VERSION,
        kill_switch: rt.kill_switch.state.level,
      });
    }
    return {
      status: "ready",
      ready: true,
      draining: false,
      service: rt.settings.service_name,
      version: VERSION,
      kill_switch: rt.kill_switch.state.level,
    };
  });

  app.post("/v1/sessions", { preHandler: [requireApiAuth] }, async (request, reply) => {
    if (rt.shutdown.isDraining) {
      return reply.code(503).send({ detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` });
    }
    const parsed = CreateHostedSessionRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = getCaller(request);
    const req = parsed.data;

    if (!caller.is_admin) {
      if (req.principal_id !== undefined && req.principal_id !== caller.principal_id) {
        return reply.code(403).send({ detail: "PRINCIPAL_IMPERSONATION_DENIED" });
      }
      if (req.org_id !== undefined && req.org_id !== caller.org_id) {
        return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
      }
    }

    const effectivePrincipalId = caller.is_admin
      ? (req.principal_id ?? caller.principal_id)
      : caller.principal_id;
    const effectiveOrgId = caller.is_admin ? (req.org_id ?? caller.org_id) : caller.org_id;
    const effectiveTeamId = caller.is_admin
      ? (req.team_id ?? caller.team_id ?? "platform-team")
      : (caller.team_id ?? req.team_id ?? "platform-team");

    let rec;
    try {
      if (
        caller.auth_scheme === "signed_bearer" &&
        effectiveOrgId === caller.org_id &&
        effectivePrincipalId === caller.principal_id
      ) {
        rt.ensureSignedBearerPrincipal({
          principal_id: caller.principal_id,
          org_id: caller.org_id,
          team_id: effectiveTeamId,
          roles: caller.roles,
        });
      }
      rec = await rt.createHostedSession({
        principal_id: effectivePrincipalId,
        org_id: effectiveOrgId,
        team_id: effectiveTeamId,
        project_id: req.project_id,
        app_id: req.app_id,
        workspace_id: req.workspace_id,
        harness_kind: req.harness_kind,
        permission_tier: req.permission_tier,
        model_id: req.model_id,
        sandbox_backend: req.sandbox_backend,
        conversation_id: req.conversation_id ?? null,
        hot_switch_from_harness: req.hot_switch_from_harness ?? null,
      });
    } catch (err) {
      if (err instanceof ServiceDrainingError) {
        return reply.code(503).send({ detail: err.message });
      }
      if (
        err instanceof AuthzDeniedError ||
        err instanceof HarnessCapabilityError ||
        (err instanceof Error && err.name === "AuthzDeniedError")
      ) {
        return reply.code(403).send({ detail: err.message });
      }
      if (
        err instanceof Error &&
        (err.message.startsWith("RATE_LIMITED:") ||
          err.message.startsWith("DRF_NOISY_NEIGHBOR_LIMIT:"))
      ) {
        return reply.code(429).header("Retry-After", "1").send({ detail: err.message });
      }
      return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
    }

    let initialTurn: Record<string, unknown> | null = null;
    const initialPrompt = req.prompt || req.query || null;
    if (initialPrompt) {
      try {
        initialTurn = await rt.promptSession(rec.session_id, { prompt: initialPrompt });
      } catch (err) {
        await rt.closeSessionAsync(rec.session_id).catch(() => undefined);
        if (err instanceof UnpricedModelError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (
          err instanceof BudgetExceededError ||
          (err instanceof Error &&
            (err.name === "RateLimitError" || err.message.startsWith("RATE_LIMITED")))
        ) {
          return reply.code(429).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("SESSION_NOT_ACTIVE:")) {
          return reply.code(409).send({ detail: err.message });
        }
        return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    }

    return {
      run_id: rec.session_id,
      session: rt.summarizeSession(rec.session_id),
      stream_url: `/v1/sessions/${rec.session_id}/stream`,
      history_url: `/v1/sessions/${rec.session_id}/history`,
      initial_turn: initialTurn,
    };
  });

  app.get("/v1/sessions", { preHandler: [requireApiAuth] }, async (request) => {
    const caller = getCaller(request);
    return {
      sessions: caller.is_admin
        ? rt.listSessions()
        : rt.listSessions({ org_id: caller.org_id }),
    };
  });

  app.get<{
    Params: { session_id: string };
    Querystring: { since_seq?: string; limit?: string };
  }>(
    "/v1/sessions/:session_id/history",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      let sinceSeq = 0;
      if (request.query.since_seq !== undefined) {
        const rawSince = String(request.query.since_seq).trim();
        if (!/^-?\d+$/.test(rawSince)) {
          return reply.code(422).send({ detail: `INVALID_SINCE_SEQ:${rawSince}` });
        }
        const parsedSeq = Number.parseInt(rawSince, 10);
        if (!Number.isSafeInteger(parsedSeq)) {
          return reply.code(422).send({ detail: `INVALID_SINCE_SEQ:${rawSince}` });
        }
        sinceSeq = parsedSeq;
      }
      let limit = 500;
      if (request.query.limit !== undefined) {
        const rawLim = String(request.query.limit).trim();
        if (!/^\d+$/.test(rawLim)) {
          return reply.code(422).send({ detail: `INVALID_LIMIT:${rawLim}` });
        }
        const parsedLim = Number.parseInt(rawLim, 10);
        if (parsedLim < 1 || parsedLim > 2000) {
          return reply.code(422).send({ detail: `INVALID_LIMIT:${rawLim}` });
        }
        limit = parsedLim;
      }
      const caller = getCaller(request);
      try {
        const frames = rt.readHistory(request.params.session_id, {
          since_seq: sinceSeq,
          org_id: caller.is_admin ? null : caller.org_id,
          limit,
        });
        return { session_id: request.params.session_id, since_seq: sinceSeq, limit, frames };
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (err instanceof AuthzDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.get<{
    Params: { session_id: string };
    Querystring: {
      wire_format?: string;
      follow?: string;
      heartbeat_seconds?: string;
      idle_timeout_seconds?: string;
    };
  }>(
    "/v1/sessions/:session_id/stream",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      if (rt.shutdown.isDraining) {
        return reply.code(503).send({ detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` });
      }
      const caller = getCaller(request);
      const rawLast = request.headers["last-event-id"];
      const lastStr = typeof rawLast === "string" ? rawLast.trim() : "";
      const afterSeq = /^\d+$/.test(lastStr) ? Number.parseInt(lastStr, 10) : 0;
      const wireFormat =
        request.query.wire_format === "agui_v1" ? ("agui_v1" as const) : ("console" as const);
      const follow = request.query.follow === "true" || request.query.follow === "1";
      const minHbSec = rt.settings.is_non_dev ? 1 : 0.02;
      const minIdleSec = rt.settings.is_non_dev ? 5 : 0.05;
      const hbSec = Math.min(
        60,
        Math.max(
          minHbSec,
          request.query.heartbeat_seconds !== undefined &&
            Number.isFinite(Number(request.query.heartbeat_seconds)) &&
            Number(request.query.heartbeat_seconds) > 0
            ? Number(request.query.heartbeat_seconds)
            : rt.settings.northbound_timeouts.sse_heartbeat_interval_s,
        ),
      );
      const idleSec = Math.min(
        300,
        Math.max(
          minIdleSec,
          request.query.idle_timeout_seconds !== undefined &&
            Number.isFinite(Number(request.query.idle_timeout_seconds)) &&
            Number(request.query.idle_timeout_seconds) > 0
            ? Number(request.query.idle_timeout_seconds)
            : rt.settings.northbound_timeouts.chunk_idle_timeout_s,
        ),
      );

      try {
        const initialFrames = rt.readHistory(request.params.session_id, {
          since_seq: afterSeq,
          org_id: caller.is_admin ? null : caller.org_id,
        });
        const hdrs = sseResponseHeaders();
        if (!follow) {
          const sseBody = await rt.shutdown.trackStream(async () =>
            initialFrames.map((ev) => rt.formatSingleAguiFrame(ev, { wire_format: wireFormat })).join(""),
          );
          for (const [k, v] of Object.entries(hdrs)) {
            reply.header(k, v);
          }
          return reply.code(200).type("text/event-stream").send(sseBody);
        }

        // True streaming SSE via reply.hijack() + reply.raw.write() with disconnect cleanup
        await rt.shutdown.trackStream(async () => {
          reply.hijack();
          const outHeaders: Record<string, string> = {
            "Content-Type": "text/event-stream; charset=utf-8",
            ...hdrs,
          };
          for (const [hk, hv] of Object.entries(reply.getHeaders())) {
            if (hv !== undefined && !(hk.toLowerCase() in outHeaders)) {
              outHeaders[hk] = Array.isArray(hv) ? hv.join(", ") : String(hv);
            }
          }
          reply.raw.writeHead(200, outHeaders);

          let lastSeq = afterSeq;
          let sawTerminal = false;
          for (const ev of initialFrames) {
            lastSeq = Math.max(lastSeq, ev.seq);
            reply.raw.write(rt.formatSingleAguiFrame(ev, { wire_format: wireFormat }));
            if (
              ev.frame_type === "durable" &&
              (ev.payload["event"] === "run_completed" || ev.payload["event"] === "run_aborted")
            ) {
              sawTerminal = true;
            }
          }
          if (sawTerminal || rt.shutdown.isDraining || request.raw.destroyed || reply.raw.writableEnded) {
            if (!reply.raw.writableEnded) reply.raw.end();
            return;
          }

          const hbMs = Math.max(10, Math.round(hbSec * 1000));
          const idleMs = Math.max(20, Math.round(idleSec * 1000));
          await new Promise<void>((resolve) => {
            let lastDataTs = Date.now();
            let done = false;
            const finish = () => {
              if (done) return;
              done = true;
              clearInterval(hbTimer);
              clearInterval(idleTimer);
              request.raw.off("close", finish);
              reply.raw.off("close", finish);
              unsub();
              if (!reply.raw.writableEnded) {
                reply.raw.end();
              }
              resolve();
            };
            const unsub = rt.subscribeSessionStream(request.params.session_id, (ev) => {
              if (done || ev.seq <= lastSeq) return;
              lastSeq = ev.seq;
              lastDataTs = Date.now();
              if (!reply.raw.writableEnded) {
                reply.raw.write(rt.formatSingleAguiFrame(ev, { wire_format: wireFormat }));
              }
              if (
                ev.frame_type === "durable" &&
                (ev.payload["event"] === "run_completed" || ev.payload["event"] === "run_aborted")
              ) {
                finish();
              }
            });
            request.raw.on("close", finish);
            reply.raw.on("close", finish);
            const hbTimer = setInterval(() => {
              if (done || rt.shutdown.isDraining || reply.raw.writableEnded) {
                finish();
                return;
              }
              if (Date.now() - lastDataTs < idleMs) {
                reply.raw.write(": keepalive\n\n");
              }
            }, hbMs);
            hbTimer.unref();
            const idleTimer = setInterval(() => {
              const elapsed = Date.now() - lastDataTs;
              if (done || rt.shutdown.isDraining || reply.raw.writableEnded) {
                finish();
                return;
              }
              if (elapsed >= idleMs) {
                const evName = wireFormat === "agui_v1" ? "RUN_ERROR" : "error";
                const errJson = escapeSseData(
                  JSON.stringify({
                    run_id: request.params.session_id,
                    code: "CHUNK_IDLE_TIMEOUT",
                    idle_seconds: Number((elapsed / 1000).toFixed(3)),
                  }),
                );
                reply.raw.write(`event: ${evName}\ndata: ${errJson}\n\n`);
                finish();
              }
            }, Math.min(hbMs, Math.max(10, Math.floor(idleMs / 3))));
            idleTimer.unref();
          });
        });
        return;
      } catch (err) {
        if (err instanceof ServiceDrainingError) {
          return reply.code(503).send({ detail: err.message });
        }
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (err instanceof AuthzDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/prompt",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      if (rt.shutdown.isDraining) {
        return reply.code(503).send({ detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` });
      }
      const parsed = PromptRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const caller = getCaller(request);
      try {
        const rec = rt.requireSession(request.params.session_id);
        if (!caller.is_admin && rec.attribution.org_id !== caller.org_id) {
          return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
        }
        return await rt.promptSession(request.params.session_id, {
          prompt: parsed.data.prompt,
          trigger_prod_release_approval: parsed.data.trigger_prod_release_approval,
        });
      } catch (err) {
        if (err instanceof ServiceDrainingError) {
          return reply.code(503).send({ detail: err.message });
        }
        if (err instanceof AuthzDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        if (err instanceof HostedSessionNotFoundError || err instanceof UnpricedModelError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (
          err instanceof BudgetExceededError ||
          (err instanceof Error &&
            (err.name === "RateLimitError" || err.message.startsWith("RATE_LIMITED")))
        ) {
          return reply.code(429).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("SESSION_NOT_ACTIVE:")) {
          return reply.code(409).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
          return reply.code(503).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/suspend",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      const caller = getCaller(request);
      try {
        const rec = rt.requireSession(request.params.session_id);
        if (!caller.is_admin && rec.attribution.org_id !== caller.org_id) {
          return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
        }
        const cursor = rt.suspendSession(request.params.session_id);
        return { session_id: request.params.session_id, suspended_cursor_seq: cursor };
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("SESSION_NOT_ACTIVE:")) {
          return reply.code(409).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/approve",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      const parsed = ApproveHitlRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const caller = getCaller(request);
      if (!hasApproverRole(caller)) {
        return reply.code(403).send({ detail: "APPROVER_ROLE_REQUIRED" });
      }
      let res: Record<string, unknown>;
      try {
        const rec = rt.requireSession(request.params.session_id);
        if (!caller.is_admin && rec.attribution.org_id !== caller.org_id) {
          return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
        }
        if (!caller.is_admin && rec.principal_id === caller.principal_id) {
          return reply.code(403).send({ detail: "SELF_APPROVAL_FORBIDDEN" });
        }
        res = rt.resolveHitlApproval(request.params.session_id, {
          ticket_id: parsed.data.ticket_id,
          decision: parsed.data.decision,
          hmac_signature: parsed.data.hmac_signature,
          presented_args: parsed.data.presented_args ?? null,
          approver_principal_id: caller.principal_id,
          allow_admin_override: caller.is_admin,
        });
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      if (!res["ok"]) {
        return reply.code(403).send({ detail: String(res["code"] ?? "APPROVAL_DENIED") });
      }
      return res;
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/abort",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      const caller = getCaller(request);
      try {
        const rec = rt.requireSession(request.params.session_id);
        if (!caller.is_admin && rec.attribution.org_id !== caller.org_id) {
          return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
        }
        const summary = await rt.closeSessionAsync(request.params.session_id);
        return { aborted: true, session: summary };
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { principal_id: string } }>(
    "/v1/scim/users/:principal_id/offboard",
    async (request, reply) => {
      const rawAuth =
        typeof request.headers["authorization"] === "string"
          ? request.headers["authorization"]
          : "";
      const token = rawAuth.startsWith("Bearer ") ? rawAuth.slice(7).trim() : rawAuth.trim();
      if (!token || !timingSafeEqualStr(token, rt.settings.scim_bearer_token)) {
        return reply.code(403).send({ detail: "INVALID_SCIM_BEARER_TOKEN" });
      }
      try {
        return await rt.scimOffboardUserAsync(request.params.principal_id);
      } catch (err) {
        return reply.code(404).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.get<{ Querystring: { org_id?: string } }>(
    "/v1/billing/chargeback",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      const caller = getCaller(request);
      if (!hasCapability(caller, "finops.billing.read")) {
        return reply.code(403).send({ detail: "MISSING_CAPABILITY:finops.billing.read" });
      }
      if (!caller.is_admin && request.query.org_id && request.query.org_id !== caller.org_id) {
        return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
      }
      const targetOrg = caller.is_admin ? (request.query.org_id ?? null) : caller.org_id;
      return rt.finops.chargebackReport({ orgId: targetOrg });
    },
  );

  app.get<{ Querystring: { org_id?: string } }>(
    "/v1/audit/soc2-evidence",
    { preHandler: [requireApiAuth] },
    async (request, reply) => {
      const caller = getCaller(request);
      const canReadAudit =
        hasCapability(caller, "audit.evidence.read") ||
        hasCapability(caller, "finops.billing.read") ||
        caller.roles.some((r) => r.trim().toLowerCase() === "auditor");
      if (!canReadAudit) {
        return reply.code(403).send({ detail: "MISSING_CAPABILITY:audit.evidence.read" });
      }
      if (!caller.is_admin && request.query.org_id && request.query.org_id !== caller.org_id) {
        return reply.code(403).send({ detail: "CROSS_ORG_ACCESS_DENIED" });
      }
      const targetOrg = caller.is_admin ? (request.query.org_id ?? "org-default") : caller.org_id;
      return rt.audit.exportSoc2EvidenceBundle({ orgId: targetOrg });
    },
  );

  app.post(
    "/v1/admin/kill-switch",
    { preHandler: [requireAdmin] },
    async (request, reply) => {
      const parsed = KillSwitchPayloadSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      let stdLv: StandardKillSwitchLevel;
      try {
        stdLv = normalizeKillSwitchLevel({ level: parsed.data.level, active: parsed.data.active });
      } catch (err) {
        return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
      }
      const lv = HUB_KS_MAP[stdLv];
      const st = rt.kill_switch.setLevel(lv, parsed.data.reason || "ops_console", "ops", {
        shed_tools: parsed.data.shed_tools ?? [],
        shed_lanes: parsed.data.shed_lanes ?? [],
      });
      return {
        level: st.level,
        reason: st.reason,
        shed_tools: [...st.shed_tools],
        shed_lanes: [...st.shed_lanes],
        allow_high_risk_writes: st.allowHighRiskWrites(),
        allow_new_sandboxes: st.allowNewSandboxes(),
        allow_any_execution: st.allowAnyExecution(),
      };
    },
  );

  app.post("/v1/eval/benchmark", { preHandler: [requireApiAuth] }, async (request, reply) => {
    const caller = getCaller(request);
    if (!hasCapability(caller, "eval.benchmark.run")) {
      return reply.code(403).send({ detail: "MISSING_CAPABILITY:eval.benchmark.run" });
    }
    const parsed = BenchmarkRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    return new CrossHarnessBenchmarkRunner(rt.settings).runMatrix({ trials: parsed.data.trials });
  });

  const authContext: NorthboundAuthContext = {
    requireApiAuth,
    getCaller,
    tryAuthenticateHeader: (authHeader) => {
      try {
        return authenticateBearerHeader(rt, authHeader);
      } catch {
        return null;
      }
    },
    ensureCallerPrincipal: (caller, teamId) => {
      if (caller.auth_scheme === "signed_bearer") {
        rt.ensureSignedBearerPrincipal({
          principal_id: caller.principal_id,
          org_id: caller.org_id,
          team_id: teamId ?? caller.team_id ?? "platform-team",
          roles: caller.roles,
        });
      }
    },
  };

  if (rt.settings.enable_atomic_apis) {
    registerAtomicRoutes(app, rt, authContext);
  }
  registerResponsesRoutes(app, rt, authContext);
  const { dispatcher, cronScheduler } = registerTriggersAsyncRoutes(app, rt, authContext, {
    webhookDeliveryHook: options.webhookDeliveryHook ?? null,
  });
  registerInvocationsRoutes(app, rt, authContext, dispatcher);
  registerA2aRoutes(app, rt, authContext);
  registerHostingRoutes(app, rt, authContext);
  registerModelGatewayRoutes(app, rt, authContext);
  registerMcpGatewayRoutes(app, rt, authContext);
  registerOrgAdminRoutes(app, rt, requireAdmin);
  registerObservabilityRoutes(app, rt, authContext, requireAdmin);
  registerReleaseRoutes(app, rt, requireAdmin);

  const bgTimers: NodeJS.Timeout[] = [];
  if (rt.settings.enable_background_hosting_loops) {
    const reapMs = Math.max(50, Math.floor(rt.settings.sandbox_reap_interval_s * 1000));
    const reapTimer = setInterval(() => {
      rt.reaper.reapExpired();
      void rt.sandbox_broker.reapStaleInstances();
    }, reapMs);
    reapTimer.unref();
    bgTimers.push(reapTimer);
    bgTimers.push(
      rt.pod_gateway.startBackgroundReplenishTimer(
        Math.max(0.1, Math.min(rt.settings.sandbox_reap_interval_s, 10.0)),
      ),
    );
  }

  app.addHook("onClose", async () => {
    for (const timer of bgTimers) {
      clearInterval(timer);
    }
    await rt.session_store.flushMirrors();
    await dispatcher.waitAllJobs();
    cronScheduler.close();
    await rt.shutdown.drainAndFlush({ reason: "control_on_close" });
    if (ownsRuntime) {
      rt.close();
    }
  });

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessHubMcp(request, reply, rt);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  return app;
}
