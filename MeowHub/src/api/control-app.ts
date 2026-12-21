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
  installStandardHttpGovernance,
  KillSwitchPayloadSchema,
  makeBearerAdminPreHandler,
  normalizeKillSwitchLevel,
  registerMcpBearerAuthHook,
  StandardKillSwitchLevel,
  timingSafeEqualStr,
  UnpricedModelError,
  verifySignedBearerToken,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z } from "zod";

import { HubSettings } from "../config.js";
import { CrossHarnessBenchmarkRunner } from "../evaluation/benchmark.js";
import { AuthzDeniedError } from "../governance/auth-scim.js";
import { HarnessCapabilityError } from "../harnesses/base.js";
import {
  HarnessKind,
  KillSwitchLevel,
  SandboxBackendKind,
  UnifiedPermissionTier,
} from "../models.js";
import { HostedSessionNotFoundError, MeowHubRuntime } from "../runtime.js";
import { VERSION } from "../version.js";
import { buildMcpServer } from "./mcp-server.js";

const CreateHostedSessionRequestSchema = z.object({
  principal_id: z.string().default("usr_lead_eng"),
  org_id: z.string().default("org-default"),
  team_id: z.string().default("platform-team"),
  project_id: z.string().default("default-project"),
  harness_kind: z.nativeEnum(HarnessKind).default(HarnessKind.CLAUDE_CODE),
  permission_tier: z.nativeEnum(UnifiedPermissionTier).default(UnifiedPermissionTier.STRICT_ASK),
  model_id: z.string().default(""),
  sandbox_backend: z.nativeEnum(SandboxBackendKind).default(SandboxBackendKind.LOCAL_ISOLATED),
  prompt: z.string().nullable().optional(),
  query: z.string().nullable().optional(),
});

const PromptRequestSchema = z.object({
  prompt: z.string(),
  trigger_prod_release_approval: z.boolean().default(false),
});

const ApproveHitlRequestSchema = z.object({
  ticket_id: z.string(),
  decision: z.enum(["approved", "rejected"]),
  hmac_signature: z.string(),
  presented_args: z.record(z.unknown()).nullable().optional(),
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
  mcpServer: McpServer;
}

export interface CreateControlAppOptions {
  rateLimitRpm?: number | null;
}

async function handleStatelessHubMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  rt: MeowHubRuntime,
): Promise<unknown> {
  const perReqServer = buildMcpServer(rt);
  const transport = new WebStandardStreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  await perReqServer.connect(transport);
  try {
    const headers = new Headers();
    for (const [k, v] of Object.entries(request.headers)) {
      if (typeof v === "string") headers.set(k, v);
      else if (Array.isArray(v)) headers.set(k, v.join(", "));
    }
    if (!headers.has("accept")) {
      headers.set("accept", "application/json, text/event-stream");
    }
    const host = String(request.headers["host"] ?? "127.0.0.1");
    const url = new URL(request.url, `http://${host}`);
    const method = request.method.toUpperCase();
    const hasBody = method !== "GET" && method !== "HEAD" && request.body !== undefined;
    const bodyStr = hasBody
      ? typeof request.body === "string"
        ? request.body
        : JSON.stringify(request.body)
      : undefined;
    const webReq = new Request(url, { method, headers, body: bodyStr });
    const webResp = await transport.handleRequest(webReq);
    reply.code(webResp.status);
    webResp.headers.forEach((value, key) => {
      reply.header(key, value);
    });
    const respText = await webResp.text();
    return reply.send(respText);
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
  const mcpServer = buildMcpServer(rt);

  const app = Fastify({ logger: false }) as unknown as MeowHubControlApp;
  app.runtime = rt;
  app.mcpServer = mcpServer;

  const requireAdmin = makeBearerAdminPreHandler({
    adminToken: rt.settings.admin_bearer_token,
  });

  const verifyMcpBearer = (auth: string | null): Record<string, unknown> => {
    if (!auth || !auth.startsWith("Bearer ")) {
      throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", {
        statusCode: 401,
      });
    }
    const raw = auth.slice(7).trim();
    if (timingSafeEqualStr(raw, rt.settings.admin_bearer_token)) {
      return { principal: "meowhub_admin_bearer" };
    }
    verifySignedBearerToken(auth, {
      secret: rt.settings.hmac_signing_secret,
      expectedAudience: "meowhub",
    });
    return { principal: "meowhub_signed_bearer" };
  };

  installStandardHttpGovernance(app, {
    serviceName: rt.settings.service_name,
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: rt.settings.redis_url,
    killSwitchProvider: () => rt.kill_switch.state.level,
  });

  // Explicit CORS allowlist (never '*' with credentials!)
  const allowedOrigins = new Set(rt.settings.cors_allowed_origins);
  const allowWildcardOrigin = !rt.settings.cors_allow_credentials && allowedOrigins.has("*");
  app.addHook("onRequest", async (request, reply) => {
    const origin =
      typeof request.headers["origin"] === "string" ? request.headers["origin"] : null;
    if (origin && (allowWildcardOrigin || allowedOrigins.has(origin))) {
      if (allowWildcardOrigin) {
        reply.header("Access-Control-Allow-Origin", "*");
      } else {
        reply.header("Access-Control-Allow-Origin", origin);
        reply.header("Vary", "Origin");
      }
      if (rt.settings.cors_allow_credentials) {
        reply.header("Access-Control-Allow-Credentials", "true");
      }
      reply.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE");
      reply.header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, X-Org-Id, Last-Event-ID",
      );
      if (request.method === "OPTIONS") {
        return reply.code(204).send();
      }
    }
    return undefined;
  });

  registerMcpBearerAuthHook(app, {
    verifier: verifyMcpBearer,
    requireAuth: true,
  });

  app.get("/healthz", async () => ({
    status: "ok",
    service: rt.settings.service_name,
    version: VERSION,
    profile: rt.settings.profile,
    egress_proxy_port: rt.settings.egress_proxy_port,
    kill_switch: rt.kill_switch.state.level,
    zero_data_retention: rt.settings.zero_data_retention,
    inference_geo: rt.settings.inference_geo,
    supported_harnesses: Object.values(HarnessKind),
    siblings: rt.mcp_gateway.siblingUrls(),
  }));

  app.get("/readyz", async () => ({
    status: "ready",
    ready: true,
    service: rt.settings.service_name,
    version: VERSION,
    kill_switch: rt.kill_switch.state.level,
  }));

  app.post("/v1/sessions", async (request, reply) => {
    const parsed = CreateHostedSessionRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const req = parsed.data;
    let rec;
    try {
      rec = await rt.createHostedSession({
        principal_id: req.principal_id,
        org_id: req.org_id,
        team_id: req.team_id,
        project_id: req.project_id,
        harness_kind: req.harness_kind,
        permission_tier: req.permission_tier,
        model_id: req.model_id,
        sandbox_backend: req.sandbox_backend,
      });
    } catch (err) {
      if (
        err instanceof AuthzDeniedError ||
        err instanceof HarnessCapabilityError ||
        (err instanceof Error && err.name === "AuthzDeniedError")
      ) {
        return reply.code(403).send({ detail: err.message });
      }
      return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
    }

    let initialTurn: Record<string, unknown> | null = null;
    const initialPrompt = req.prompt || req.query || null;
    if (initialPrompt) {
      initialTurn = await rt.promptSession(rec.session_id, { prompt: initialPrompt });
    }

    return {
      run_id: rec.session_id,
      session: rt.summarizeSession(rec.session_id),
      stream_url: `/v1/sessions/${rec.session_id}/stream`,
      history_url: `/v1/sessions/${rec.session_id}/history`,
      initial_turn: initialTurn,
    };
  });

  app.get("/v1/sessions", async () => ({
    sessions: rt.listSessions(),
  }));

  app.get<{
    Params: { session_id: string };
    Querystring: { since_seq?: string };
  }>("/v1/sessions/:session_id/history", async (request, reply) => {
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
    try {
      const frames = rt.readHistory(request.params.session_id, { since_seq: sinceSeq });
      return { session_id: request.params.session_id, since_seq: sinceSeq, frames };
    } catch (err) {
      if (err instanceof HostedSessionNotFoundError) {
        return reply.code(404).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/stream",
    async (request, reply) => {
      const rawLast = request.headers["last-event-id"];
      const lastStr = typeof rawLast === "string" ? rawLast.trim() : "";
      const afterSeq = /^\d+$/.test(lastStr) ? Number.parseInt(lastStr, 10) : 0;
      try {
        const sseBody = rt.formatAguiSse(request.params.session_id, { after_seq: afterSeq });
        return reply
          .code(200)
          .type("text/event-stream")
          .header("Cache-Control", "no-cache")
          .header("X-Accel-Buffering", "no")
          .send(sseBody);
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/prompt",
    async (request, reply) => {
      const parsed = PromptRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        return await rt.promptSession(request.params.session_id, {
          prompt: parsed.data.prompt,
          trigger_prod_release_approval: parsed.data.trigger_prod_release_approval,
        });
      } catch (err) {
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
        if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
          return reply.code(503).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/suspend",
    async (request, reply) => {
      try {
        const rec = rt.requireSession(request.params.session_id);
        const cursor = rec.handle.doSuspendTurn();
        rec.status = "suspended";
        return { session_id: request.params.session_id, suspended_cursor_seq: cursor };
      } catch (err) {
        if (err instanceof HostedSessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/approve",
    async (request, reply) => {
      const parsed = ApproveHitlRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      let res: Record<string, unknown>;
      try {
        res = rt.resolveHitlApproval(request.params.session_id, {
          ticket_id: parsed.data.ticket_id,
          decision: parsed.data.decision,
          hmac_signature: parsed.data.hmac_signature,
          presented_args: parsed.data.presented_args ?? null,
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
    async (request, reply) => {
      try {
        const summary = rt.closeSession(request.params.session_id);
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
        return rt.scimOffboardUser(request.params.principal_id);
      } catch (err) {
        return reply.code(404).send({ detail: err instanceof Error ? err.message : String(err) });
      }
    },
  );

  app.get<{ Querystring: { org_id?: string } }>(
    "/v1/billing/chargeback",
    async (request) => rt.finops.chargebackReport({ orgId: request.query.org_id ?? null }),
  );

  app.get<{ Querystring: { org_id?: string } }>(
    "/v1/audit/soc2-evidence",
    async (request) =>
      rt.audit.exportSoc2EvidenceBundle({ orgId: request.query.org_id ?? "org-default" }),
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
      const st = rt.kill_switch.setLevel(lv, parsed.data.reason || "ops_console");
      return {
        level: st.level,
        reason: st.reason,
        allow_high_risk_writes: st.allowHighRiskWrites(),
        allow_new_sandboxes: st.allowNewSandboxes(),
        allow_any_execution: st.allowAnyExecution(),
      };
    },
  );

  app.post("/v1/eval/benchmark", async (request, reply) => {
    const parsed = BenchmarkRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    return new CrossHarnessBenchmarkRunner(rt.settings).runMatrix({ trials: parsed.data.trials });
  });

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessHubMcp(request, reply, rt);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  return app;
}
