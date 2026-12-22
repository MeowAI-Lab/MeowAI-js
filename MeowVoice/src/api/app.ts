/**
 * Fastify v5 Realtime Voice Control & Media Gateway (:8030).
 *
 * Exposes:
 * - `GET  /healthz`                                 (probed by MeowConsole Ops Panel)
 * - `GET  /readyz`                                  (readiness probe)
 * - `GET  /metrics`                                 (Prometheus text 0.0.4 via @meowai/core)
 * - `POST /v1/sessions`                             (authenticated: create inbound/outbound/WebRTC voice session)
 * - `GET  /v1/sessions`                             (authenticated: list active voice sessions)
 * - `GET  /v1/sessions/:session_id/stream`          (authenticated: Audio-Stripped AG-UI 1.0 SSE for MeowConsole)
 * - `POST /v1/sessions/:session_id/turn`            (authenticated: process audio/text voice turn)
 * - `POST /v1/sessions/:session_id/steer`           (authenticated: live steer / barge-in / mute control)
 * - `POST /v1/sessions/:session_id/approve`         (admin/approver: HMAC-SHA256 / Ed25519 L2 approval resume)
 * - `POST /v1/sessions/:session_id/abort`           (authenticated: graceful session abort & cleanup)
 * - `POST /v1/voice/webrtc/offer`                   (authenticated: Sideband-isolated WebRTC SDP Offer/Answer)
 * - `WS   /v1/voice/ws/:session_id`                 (Hardened full-duplex WS with CallProtocol & Twilio `<Stream>` handshake)
 * - `POST /v1/telephony/:provider/webhook`          (Twilio/Telnyx/Plivo signed SIP webhook + XML-escaped TwiML)
 * - `POST /v1/admin/kill-switch`                    (admin: 3-level Kill Switch matching MeowConsole protocol)
 * - `POST /v1/eval/run`                             (authenticated: Crawl -> Walk -> Run voice eval suite)
 * - `ALL  /mcp`                                     (Stateless MCP Streamable HTTP with Bearer auth & RBAC)
 */

import websocket from "@fastify/websocket";
import {
  BearerAuthError,
  buildWebRequestFromFastify,
  extractRateLimitTenant,
  getAppMetricsRegistry,
  getAppRateLimiter,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  isDevEnvironment,
  KillSwitchPayloadSchema,
  normalizeKillSwitchLevel,
  normalizeRouteBucket,
  registerMcpBearerAuthHook,
  StandardKillSwitchLevel,
  timingSafeEqualStr,
  verifySignedBearerToken,
  writeWebResponseToFastify,
} from "@meowai/core";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import WebSocket from "ws";
import { z } from "zod";

import { EngineMode, RuntimeProfile, VoiceSettings } from "../config.js";
import { VoiceEvalHarness } from "../evaluation/runner.js";
import { MuteControlQueueSaturatedError } from "../media-worker/mute-privacy.js";
import { BackpressureRejectedError } from "../media-worker/worker.js";
import { AudioCodec, AudioFormat, KillSwitchLevel } from "../models.js";
import { BudgetExhaustedError } from "../observability/budget.js";
import {
  MeowVoiceRuntime,
  SessionNotFoundError,
  type VoiceSessionContext,
} from "../runtime.js";
import { AudioStrippedControlBus } from "../transport/agui-bridge.js";
import { TwilioMediaStreamBridge } from "../transport/realtime-bridges.js";
import {
  buildTwimlStreamResponse,
  negotiatedTelephonyFormat,
  TelephonySecurityError,
  validateHostHeader,
  verifyPlivoV3Signature,
  verifyTwilioSignature,
} from "../transport/telephony.js";
import { WebRtcSignalingError } from "../transport/webrtc.js";
import {
  CallProtocolAllowlist,
  sanitizeWsCloseReason,
  type WsConnectionGuardState,
  WsSecurityError,
} from "../transport/ws-gateway.js";
import { VERSION } from "../version.js";
import { buildMcpServer, type McpCallerPrincipal } from "./mcp-server.js";

const CreateSessionRequestSchema = z.object({
  tenant_id: z.string().min(1).optional(),
  direction: z.enum(["inbound", "outbound", "webrtc"]).default("webrtc"),
  engine_mode: z.enum(EngineMode).nullable().optional(),
  codec: z.enum(AudioCodec).nullable().optional(),
  sample_rate_hz: z.number().int().positive().nullable().optional(),
  prompt: z.string().nullable().optional(),
  query: z.string().nullable().optional(),
});

const TurnRequestSchema = z.object({
  utterance: z.string(),
  use_scripted: z.boolean().default(false),
  front_brain_delegated: z.boolean().default(false),
  silence_elapsed_ms: z.number().default(0.0),
});

const SteerRequestSchema = z.object({
  action: z.enum(["barge_in", "mute", "unmute", "text"]).default("barge_in"),
  text: z.string().default(""),
  played_ms: z.number().finite().nonnegative().nullable().optional(),
  seq: z.number().int().default(1),
});

const ApproveRequestSchema = z.object({
  ticket_id: z.string(),
  decision: z.enum(["approved", "rejected"]),
  hmac_challenge: z.string(),
  expected_plan_hash: z.string().nullable().optional(),
  approver_key_id: z.string().nullable().optional(),
  ed25519_signature_b64url: z.string().nullable().optional(),
});

const WebRtcOfferRequestSchema = z.object({
  session_id: z.string(),
  sdp: z.string(),
  preferred_codec: z.enum(AudioCodec).default(AudioCodec.OPUS_FRAME),
});

const EvalRunRequestSchema = z.object({
  runs_per_case: z.number().int().min(1).max(10).default(3),
});

const VOICE_KS_MAP: Readonly<Record<StandardKillSwitchLevel, KillSwitchLevel>> = {
  [StandardKillSwitchLevel.NORMAL]: KillSwitchLevel.NORMAL,
  [StandardKillSwitchLevel.DEGRADED_READ_ONLY]: KillSwitchLevel.DEGRADED_AUDIO_ONLY,
  [StandardKillSwitchLevel.TOOL_SHEDDING]: KillSwitchLevel.READ_ONLY_INBOUND,
  [StandardKillSwitchLevel.GLOBAL_KILL]: KillSwitchLevel.GLOBAL_KILL,
};

const TWILIO_ALLOWED_STREAM_EVENTS: ReadonlySet<string> = new Set([
  "connected",
  "start",
  "media",
  "mark",
  "dtmf",
  "stop",
]);

export interface VoiceAuthPrincipal extends McpCallerPrincipal {
  readonly kind: "static_service" | "static_admin" | "signed_bearer";
  readonly tenant_id: string | null;
  readonly user_id: string;
  readonly is_admin: boolean;
  readonly is_approver: boolean;
}

export interface MeowVoiceApp extends FastifyInstance {
  runtime: MeowVoiceRuntime;
}

export interface CreateAppOptions {
  settings?: VoiceSettings | null;
  allow_live_siblings?: boolean;
  rateLimitRpm?: number | null;
}

const RAW_BODY_STORE = new WeakMap<FastifyRequest, Buffer>();
const VOICE_AUTH_PRINCIPALS = new WeakMap<FastifyRequest, VoiceAuthPrincipal>();

function readSingleHeader(
  headers: FastifyRequest["headers"],
  name: string,
): string | null {
  const raw = headers[name];
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(raw) && raw.length > 0) {
    const first = (raw[0] ?? "").trim();
    return first.length > 0 ? first : null;
  }
  return null;
}

function readExplicitTenantHeader(request: FastifyRequest): string | null {
  return readSingleHeader(request.headers, "x-tenant-id") ?? readSingleHeader(request.headers, "x-org-id");
}

function assertSessionTenantAccess(
  principal: VoiceAuthPrincipal,
  request: FastifyRequest,
  ctx: VoiceSessionContext,
): string | null {
  if (principal.is_admin) {
    return null;
  }
  if (principal.tenant_id !== null) {
    if (ctx.tenant_id !== principal.tenant_id) {
      return "CROSS_TENANT_ACCESS_DENIED";
    }
    return null;
  }
  const hdrTenant = readExplicitTenantHeader(request);
  if (hdrTenant !== null && hdrTenant !== ctx.tenant_id) {
    return "CROSS_TENANT_ACCESS_DENIED";
  }
  return null;
}

async function handleStatelessVoiceMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  rt: MeowVoiceRuntime,
): Promise<FastifyReply> {
  const callerPrincipal = getMcpAuthPrincipal<McpCallerPrincipal>(request);
  const perReqServer = buildMcpServer(rt, callerPrincipal);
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

export function createApp(
  runtime?: MeowVoiceRuntime | null,
  options: CreateAppOptions = {},
): MeowVoiceApp {
  const resolvedSettings = runtime?.settings ?? options.settings ?? new VoiceSettings();
  const defaultAllowLiveSiblings =
    resolvedSettings.profile === RuntimeProfile.PRODUCTION ||
    !isDevEnvironment(resolvedSettings.environment);
  const rt =
    runtime ??
    new MeowVoiceRuntime(resolvedSettings, {
      allow_live_siblings: options.allow_live_siblings ?? defaultAllowLiveSiblings,
    });

  const app = Fastify({ logger: false });
  app.decorate("runtime", rt);

  // Preserve exact raw body bytes for Telnyx Ed25519 / Twilio / Plivo webhooks while supporting JSON
  app.removeContentTypeParser("application/json");
  app.addContentTypeParser(
    "application/json",
    { parseAs: "buffer" },
    (request, body, done) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      RAW_BODY_STORE.set(request, buf);
      if (buf.byteLength === 0) {
        done(null, {});
        return;
      }
      try {
        done(null, JSON.parse(buf.toString("utf8")));
      } catch (err) {
        done(err instanceof Error ? err : new Error(String(err)), undefined);
      }
    },
  );

  app.addContentTypeParser(
    "application/x-www-form-urlencoded",
    { parseAs: "buffer" },
    (request, body, done) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      RAW_BODY_STORE.set(request, buf);
      const parsed: Record<string, string> = {};
      const sp = new URLSearchParams(buf.toString("utf8"));
      sp.forEach((value, key) => {
        parsed[key] = value;
      });
      done(null, parsed);
    },
  );

  app.addContentTypeParser("text/plain", { parseAs: "buffer" }, (request, body, done) => {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
    RAW_BODY_STORE.set(request, buf);
    done(null, buf.toString("utf8"));
  });

  const verifyVoiceBearer = (auth: string | null): VoiceAuthPrincipal => {
    if (!auth || !auth.startsWith("Bearer ")) {
      throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", {
        statusCode: 401,
      });
    }
    const raw = auth.slice(7).trim();
    if (!raw) {
      throw new BearerAuthError("AUTH_CONTEXT_MISSING", "Empty Bearer token", {
        statusCode: 401,
      });
    }
    if (timingSafeEqualStr(raw, rt.settings.admin_bearer_token)) {
      return {
        principal: "meowvoice_static_admin",
        kind: "static_admin",
        tenant_id: null,
        user_id: "voice_admin",
        roles: ["admin", "approver"],
        is_admin: true,
        is_approver: true,
      };
    }
    if (timingSafeEqualStr(raw, rt.settings.auth_bearer_token)) {
      return {
        principal: "meowvoice_static_bearer",
        kind: "static_service",
        tenant_id: null,
        user_id: "voice_service",
        roles: ["service"],
        is_admin: false,
        is_approver: false,
      };
    }
    const claims = verifySignedBearerToken(auth, {
      secret: rt.settings.hmac_secret,
      expectedAudience: "meowvoice",
    });
    const normRoles = claims.roles.map((r) => r.toLowerCase());
    const isAdmin = normRoles.includes("admin");
    const isApprover = isAdmin || normRoles.includes("approver");
    return {
      principal: "meowvoice_signed_bearer",
      kind: "signed_bearer",
      tenant_id: claims.tenant_id,
      user_id: claims.user_id,
      roles: normRoles,
      is_admin: isAdmin,
      is_approver: isApprover,
    };
  };

  const requireVoiceAuth = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<FastifyReply | void> => {
    const rawAuth = request.headers["authorization"];
    const authHeader = typeof rawAuth === "string" ? rawAuth : null;
    try {
      const principal = verifyVoiceBearer(authHeader);
      VOICE_AUTH_PRINCIPALS.set(request, principal);
    } catch (err) {
      const status = err instanceof BearerAuthError ? err.statusCode : 401;
      const code = err instanceof BearerAuthError ? err.code : "AUTH_INVALID";
      return reply
        .code(status)
        .header("WWW-Authenticate", 'Bearer realm="meowvoice"')
        .header("Cache-Control", "private, no-store")
        .send({ error: code, detail: code, message: "Unauthorized Bearer token." });
    }
  };

  const requireApproverAuth = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<FastifyReply | void> => {
    await requireVoiceAuth(request, reply);
    if (reply.sent) {
      return reply;
    }
    const principal = VOICE_AUTH_PRINCIPALS.get(request);
    if (!principal || !principal.is_approver) {
      return reply
        .code(403)
        .header("Cache-Control", "private, no-store")
        .send({
          error: "APPROVER_ROLE_REQUIRED",
          detail: "APPROVER_ROLE_REQUIRED",
          message: "Admin or approver role required to resolve L2 HITL approvals.",
        });
    }
  };

  const requireAdmin = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<FastifyReply | void> => {
    const rawHeader = request.headers["authorization"];
    const authorization = typeof rawHeader === "string" ? rawHeader : null;
    if (!authorization || !authorization.startsWith("Bearer ")) {
      return reply.code(401).send({ detail: "ADMIN_BEARER_TOKEN_REQUIRED" });
    }
    const raw = authorization.slice(7).trim();
    if (timingSafeEqualStr(raw, rt.settings.admin_bearer_token)) {
      return;
    }
    if (raw.startsWith("v1.")) {
      try {
        const claims = verifySignedBearerToken(authorization, {
          secret: rt.settings.hmac_secret,
          expectedAudience: "meowvoice",
        });
        if (!claims.roles.some((r) => r.toLowerCase() === "admin")) {
          return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
        }
        return;
      } catch (err) {
        if (err instanceof BearerAuthError) {
          return reply.code(err.statusCode).send({ detail: err.code });
        }
        return reply.code(401).send({ detail: "INVALID_ADMIN_BEARER_TOKEN" });
      }
    }
    return reply.code(403).send({ detail: "INVALID_ADMIN_BEARER_TOKEN" });
  };

  // Fail-closed global Host allowlist guard (anti-DNS-rebinding), exempting K8s kubelet probes
  app.addHook("onRequest", async (request, reply) => {
    const pathOnly = (request.url ?? "").split("?", 1)[0];
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (pathOnly === "/healthz" || pathOnly === "/readyz")
    ) {
      return undefined;
    }
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : "";
    try {
      validateHostHeader(rawHost, rt.settings.allowed_hosts);
    } catch {
      return reply.code(403).send({ detail: "UNTRUSTED_HOST_HEADER" });
    }
    return undefined;
  });

  // Install HTTP rate-limiting & metrics governance BEFORE MCP Bearer auth so unauthenticated /mcp floods hit 429
  installStandardHttpGovernance(app, {
    serviceName: rt.settings.service_name,
    environment: rt.settings.environment,
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: rt.settings.redis_url,
    killSwitchProvider: () => rt.kill_switch.state.level,
    deferWebsocketRateLimit: true,
  });

  registerMcpBearerAuthHook(app, {
    verifier: verifyVoiceBearer,
    requireAuth: true,
  });

  app.register(websocket, {
    options: { maxPayload: rt.settings.ws_preauth_max_payload_bytes },
  });

  app.get("/healthz", async () => ({
    status: "ok",
    service: rt.settings.service_name,
    version: VERSION,
    profile: rt.settings.profile,
    replica_id: rt.settings.replica_id,
    kill_switch: rt.kill_switch.state.level,
    zero_data_retention: rt.settings.zero_data_retention,
    inference_geo: rt.settings.inference_geo,
    siblings: rt.siblings.siblingEndpointsMetadata(),
    media_worker: rt.media_worker.stats,
  }));

  app.get("/readyz", async (_request, reply) => {
    if (rt.kill_switch.state.level === KillSwitchLevel.GLOBAL_KILL) {
      return reply.code(503).send({
        status: "not_ready",
        ready: false,
        reason: "kill_switch_global_kill",
        service: rt.settings.service_name,
        version: VERSION,
        kill_switch: rt.kill_switch.state.level,
      });
    }
    return {
      status: "ready",
      ready: true,
      service: rt.settings.service_name,
      version: VERSION,
      kill_switch: rt.kill_switch.state.level,
    };
  });

  app.post(
    "/v1/sessions",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const parsed = CreateSessionRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      const hdrTenant = readExplicitTenantHeader(request);

      let resolvedTenantId: string;
      if (!principal.is_admin && principal.tenant_id !== null) {
        if (req.tenant_id !== undefined && req.tenant_id !== principal.tenant_id) {
          return reply.code(403).send({ detail: "CROSS_TENANT_FORBIDDEN" });
        }
        if (hdrTenant !== null && hdrTenant !== principal.tenant_id) {
          return reply.code(403).send({ detail: "CROSS_TENANT_FORBIDDEN" });
        }
        resolvedTenantId = principal.tenant_id;
      } else if (principal.kind === "static_service") {
        if (req.tenant_id !== undefined && hdrTenant !== null && req.tenant_id !== hdrTenant) {
          return reply.code(403).send({ detail: "CROSS_TENANT_FORBIDDEN" });
        }
        resolvedTenantId = req.tenant_id ?? hdrTenant ?? rt.domain_config.default_tenant_id;
      } else {
        resolvedTenantId = req.tenant_id ?? hdrTenant ?? rt.domain_config.default_tenant_id;
      }

      const fmt =
        req.codec != null || req.sample_rate_hz != null
          ? new AudioFormat({
              codec: req.codec ?? AudioCodec.PCM16,
              sample_rate_hz: req.sample_rate_hz ?? 24000,
            })
          : null;

      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.createSession({
          tenant_id: resolvedTenantId,
          direction: req.direction,
          engine_mode: req.engine_mode ?? null,
          audio_format: fmt,
        });
      } catch (err) {
        return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
      }

      let initialTurn: Record<string, unknown> | null = null;
      const initialInput = req.prompt ?? req.query ?? null;
      if (initialInput) {
        try {
          initialTurn = await rt.processUserTurn(ctx.session_id, {
            utterance: initialInput,
            use_scripted: true,
            front_brain_delegated: true,
          });
        } catch (err) {
          await rt.closeSession(ctx.session_id).catch(() => undefined);
          if (err instanceof BudgetExhaustedError || err instanceof BackpressureRejectedError) {
            return reply.code(429).send({ detail: err.message });
          }
          if (err instanceof Error && err.message.includes("FAIL_CLOSED_SECRET_VIOLATION")) {
            return reply.code(502).send({ detail: err.message });
          }
          if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
            return reply.code(503).send({ detail: err.message });
          }
          return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
        }
      }

      const summary = await rt.summarizeSession(ctx.session_id);
      return {
        run_id: ctx.session_id,
        session: summary,
        stream_url: `/v1/sessions/${ctx.session_id}/stream`,
        ws_url: `/v1/voice/ws/${ctx.session_id}`,
        webrtc_offer_url: "/v1/voice/webrtc/offer",
        initial_turn: initialTurn,
      };
    },
  );

  app.get(
    "/v1/sessions",
    { preHandler: [requireVoiceAuth] },
    async (request) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      let tenantFilter: string | null = null;
      if (!principal.is_admin) {
        tenantFilter = principal.tenant_id ?? readExplicitTenantHeader(request);
      }
      const items = await rt.listSessions({ tenant_id: tenantFilter });
      return { sessions: items };
    },
  );

  app.get<{
    Params: { session_id: string };
    Querystring: { once?: string };
  }>(
    "/v1/sessions/:session_id/stream",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const sessionId = request.params.session_id;
      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.resolveSession(sessionId);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      const tenantErr = assertSessionTenantAccess(principal, request, ctx);
      if (tenantErr) {
        return reply.code(403).send({ detail: tenantErr });
      }

      const rawLastId = request.headers["last-event-id"];
      const lastIdStr = typeof rawLastId === "string" ? rawLastId.trim() : "";
      const afterSeq = /^\d+$/.test(lastIdStr) ? Number.parseInt(lastIdStr, 10) : 0;
      const onceParam = (request.query.once ?? "").toLowerCase();
      const isOnce = onceParam === "true" || onceParam === "1";

      if (isOnce) {
        const frames = rt.control_bus
          .listEvents(sessionId, afterSeq)
          .map((ev) => AudioStrippedControlBus.formatSseFrame(ev))
          .join("");
        return reply.code(200).type("text/event-stream").send(frames);
      }

      reply.hijack();
      reply.raw.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      });

      const abortController = new AbortController();
      const onDisconnect = (): void => {
        if (!abortController.signal.aborted) {
          abortController.abort();
        }
      };
      reply.raw.once("close", onDisconnect);
      reply.raw.on("error", onDisconnect);
      request.raw.once("close", onDisconnect);
      request.raw.on("error", onDisconnect);

      const gen = rt.control_bus.subscribeSse(sessionId, {
        last_event_id: afterSeq,
        signal: abortController.signal,
      });

      try {
        for await (const frame of gen) {
          if (abortController.signal.aborted || reply.raw.writableEnded || reply.raw.destroyed) {
            break;
          }
          try {
            reply.raw.write(frame);
          } catch {
            onDisconnect();
            break;
          }
        }
      } finally {
        reply.raw.off("close", onDisconnect);
        reply.raw.off("error", onDisconnect);
        request.raw.off("close", onDisconnect);
        request.raw.off("error", onDisconnect);
        if (!abortController.signal.aborted) {
          abortController.abort();
        }
        if (!reply.raw.writableEnded && !reply.raw.destroyed) {
          try {
            reply.raw.end();
          } catch {
            // Ignore write-after-close on broken client socket
          }
        }
      }
      return reply;
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/turn",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const parsed = TurnRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.resolveSession(request.params.session_id);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      const tenantErr = assertSessionTenantAccess(principal, request, ctx);
      if (tenantErr) {
        return reply.code(403).send({ detail: tenantErr });
      }
      try {
        return await rt.processUserTurn(request.params.session_id, {
          utterance: req.utterance,
          use_scripted: req.use_scripted,
          front_brain_delegated: req.front_brain_delegated,
          silence_elapsed_ms: req.silence_elapsed_ms,
        });
      } catch (err) {
        if (err instanceof BudgetExhaustedError || err instanceof BackpressureRejectedError) {
          return reply.code(429).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.includes("FAIL_CLOSED_SECRET_VIOLATION")) {
          return reply.code(502).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
          return reply.code(503).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/steer",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const parsed = SteerRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      const sessionId = request.params.session_id;
      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.resolveSession(sessionId);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      const tenantErr = assertSessionTenantAccess(principal, request, ctx);
      if (tenantErr) {
        return reply.code(403).send({ detail: tenantErr });
      }

      if (req.action === "barge_in") {
        return rt.handleBargeIn(sessionId, {
          provisional_transcript: req.text,
          played_ms: req.played_ms ?? null,
        });
      }
      if (req.action === "mute" || req.action === "unmute") {
        try {
          const res = ctx.mute.setMuted(req.action === "mute", req.seq);
          rt.control_bus.publish(sessionId, "state_delta", {
            muted: res.is_muted,
            generation: res.generation,
          });
          return {
            muted: res.is_muted,
            generation: res.generation,
            buffers_reset: res.buffers_reset,
          };
        } catch (err) {
          if (err instanceof MuteControlQueueSaturatedError) {
            await rt.closeSession(sessionId).catch(() => undefined);
            return reply.code(503).send({ detail: err.message });
          }
          throw err;
        }
      }
      try {
        return await rt.processUserTurn(sessionId, { utterance: req.text, use_scripted: true });
      } catch (err) {
        if (err instanceof BudgetExhaustedError || err instanceof BackpressureRejectedError) {
          return reply.code(429).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.includes("FAIL_CLOSED_SECRET_VIOLATION")) {
          return reply.code(502).send({ detail: err.message });
        }
        if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
          return reply.code(503).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/approve",
    { preHandler: [requireApproverAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const parsed = ApproveRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      const sessionId = request.params.session_id;
      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.resolveSession(sessionId);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      const tenantErr = assertSessionTenantAccess(principal, request, ctx);
      if (tenantErr) {
        return reply.code(403).send({ detail: tenantErr });
      }

      let res: Record<string, unknown>;
      try {
        res = await rt.resolveApproval(sessionId, {
          ticket_id: req.ticket_id,
          decision: req.decision,
          hmac_challenge: req.hmac_challenge,
          expected_plan_hash: req.expected_plan_hash ?? null,
          approver_key_id: req.approver_key_id ?? null,
          ed25519_signature_b64url: req.ed25519_signature_b64url ?? null,
        });
      } catch (err) {
        if (err instanceof Error && err.message.includes("FAIL_CLOSED_SECRET_VIOLATION")) {
          return reply.code(502).send({ detail: err.message });
        }
        throw err;
      }
      if (!res["ok"]) {
        const errCode = String(res["code"] ?? "APPROVAL_REJECTED");
        const status =
          errCode === "KILL_SWITCH_L2_WRITES_BLOCKED"
            ? 503
            : errCode === "APPROVAL_IN_FLIGHT"
              ? 409
              : errCode === "SIBLING_EXECUTION_FAILED"
                ? 502
                : 403;
        return reply.code(status).send({ detail: errCode, ...res });
      }
      return res;
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/abort",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const sessionId = request.params.session_id;
      let ctx: VoiceSessionContext;
      try {
        ctx = await rt.resolveSession(sessionId);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      const tenantErr = assertSessionTenantAccess(principal, request, ctx);
      if (tenantErr) {
        return reply.code(403).send({ detail: tenantErr });
      }
      const summary = await rt.closeSession(sessionId);
      return { aborted: true, session: summary };
    },
  );

  app.post(
    "/v1/voice/webrtc/offer",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const principal = VOICE_AUTH_PRINCIPALS.get(request)!;
      const parsed = WebRtcOfferRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      try {
        const ctx = await rt.resolveSession(req.session_id);
        const tenantErr = assertSessionTenantAccess(principal, request, ctx);
        if (tenantErr) {
          return reply.code(403).send({ detail: tenantErr });
        }
        if (ctx.active_webrtc_call_id) {
          rt.webrtc.hangUp(ctx.active_webrtc_call_id, true);
        }
        const offerRes = rt.webrtc.acceptOffer({
          session_id: req.session_id,
          offer_sdp: req.sdp,
          preferred_codec: req.preferred_codec,
        });
        ctx.active_webrtc_call_id = offerRes.call_id;
        return {
          session_id: offerRes.session_id,
          call_id: offerRes.call_id,
          sdp: offerRes.answer_sdp,
          data_channel_label: offerRes.data_channel_label,
          ice_servers: offerRes.ice_servers,
          sideband_isolated: offerRes.sideband_isolated,
          allowed_client_events: offerRes.allowed_client_events,
        };
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        if (err instanceof WebRtcSignalingError) {
          return reply.code(400).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  // Encapsulated telephony webhook plugin accepting arbitrary / non-JSON raw payloads without premature 415/400
  app.register(async (webhookApp) => {
    webhookApp.removeAllContentTypeParsers();
    webhookApp.addContentTypeParser("*", { parseAs: "buffer" }, (request, body, done) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      RAW_BODY_STORE.set(request, buf);
      done(null, buf);
    });

    webhookApp.post<{ Params: { provider: string } }>(
      "/v1/telephony/:provider/webhook",
      async (request, reply) => {
        const xFwdHost = request.headers["x-forwarded-host"];
        const hdrHost = request.headers["host"];
        const hostHdr =
          (typeof xFwdHost === "string" && xFwdHost) ||
          (typeof hdrHost === "string" && hdrHost) ||
          "";

        let validatedHost: string;
        try {
          validatedHost = validateHostHeader(hostHdr, rt.settings.allowed_hosts);
        } catch (err) {
          if (err instanceof TelephonySecurityError) {
            return reply.code(403).send({ detail: err.message });
          }
          throw err;
        }

        const rawBody =
          RAW_BODY_STORE.get(request) ??
          (Buffer.isBuffer(request.body)
            ? request.body
            : typeof request.body === "string"
              ? Buffer.from(request.body, "utf8")
              : request.body != null
                ? Buffer.from(JSON.stringify(request.body), "utf8")
                : Buffer.alloc(0));

        const contentType = String(request.headers["content-type"] ?? "").toLowerCase();
        const params: Record<string, string> = {};
        const bodyText = rawBody.toString("utf8");
        if (contentType.includes("application/x-www-form-urlencoded")) {
          const sp = new URLSearchParams(bodyText);
          sp.forEach((v, k) => {
            params[k] = v;
          });
        } else if (bodyText) {
          try {
            const obj = JSON.parse(bodyText) as unknown;
            if (obj !== null && typeof obj === "object" && !Array.isArray(obj)) {
              for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
                params[String(k)] = String(v);
              }
            }
          } catch {
            const sp = new URLSearchParams(bodyText);
            sp.forEach((v, k) => {
              params[k] = v;
            });
          }
        }

        const rawFwdProto = request.headers["x-forwarded-proto"];
        const fwdProtoFirst =
          typeof rawFwdProto === "string"
            ? (rawFwdProto.split(",")[0] ?? "").trim().toLowerCase()
            : Array.isArray(rawFwdProto) && rawFwdProto.length > 0
              ? (rawFwdProto[0]?.split(",")[0] ?? "").trim().toLowerCase()
              : "";
        const reqProto =
          request.protocol === "https" || request.protocol === "http" ? request.protocol : "http";
        const proto =
          fwdProtoFirst === "http" || fwdProtoFirst === "https" ? fwdProtoFirst : reqProto;
        // Always use validatedHost consistently for reverse-proxy Twilio/Plivo HMAC verification
        let reqHost = validatedHost;
        if (proto === "http" && reqHost.endsWith(":80")) {
          reqHost = reqHost.slice(0, -3);
        } else if (proto === "https" && reqHost.endsWith(":443")) {
          reqHost = reqHost.slice(0, -4);
        }
        const fullUrl = `${proto}://${reqHost}${request.url}`;

        const normProvider = request.params.provider.toLowerCase();
        if (normProvider === "twilio") {
          const sig = String(request.headers["x-twilio-signature"] ?? "");
          if (
            !verifyTwilioSignature({
              auth_token: rt.settings.twilio_auth_token,
              url: fullUrl,
              params,
              signature_header: sig,
            })
          ) {
            return reply.code(403).send({ detail: "INVALID_TWILIO_SIGNATURE" });
          }
        } else if (normProvider === "plivo") {
          const sig = String(request.headers["x-plivo-signature-v3"] ?? "");
          const nonce = String(request.headers["x-plivo-signature-v3-nonce"] ?? "");
          if (
            !verifyPlivoV3Signature({
              auth_token: rt.settings.plivo_auth_token,
              method: request.method,
              url: fullUrl,
              nonce,
              signature_header: sig,
              params,
            })
          ) {
            return reply.code(403).send({ detail: "INVALID_PLIVO_SIGNATURE" });
          }
        } else if (normProvider === "telnyx") {
          const ts = String(request.headers["telnyx-timestamp"] ?? "");
          const sig = String(request.headers["telnyx-signature-ed25519"] ?? "");
          if (!rt.settings.telnyx_public_key_hex) {
            return reply.code(403).send({ detail: "TELNYX_PUBKEY_NOT_CONFIGURED" });
          }
          const pubBytes = Buffer.from(rt.settings.telnyx_public_key_hex, "hex");
          if (
            !rt.telnyx_verifier.verify({
              public_key_bytes: pubBytes,
              timestamp_header: ts,
              signature_b64: sig,
              raw_body: rawBody,
            })
          ) {
            return reply.code(403).send({ detail: "INVALID_OR_REPLAYED_TELNYX_SIGNATURE" });
          }
        } else {
          return reply
            .code(400)
            .send({ detail: `Unsupported telephony provider: ${request.params.provider}` });
        }

        const fmt = negotiatedTelephonyFormat(normProvider);
        let ctx: VoiceSessionContext;
        try {
          ctx = await rt.createSession({ direction: "inbound", audio_format: fmt });
        } catch (err) {
          if (err instanceof Error && err.message.startsWith("KILL_SWITCH_")) {
            return reply.code(503).send({ detail: err.message });
          }
          throw err;
        }
        const ephemeralStreamToken = rt.ws_governor.issueEphemeralStreamToken({
          session_id: ctx.session_id,
          ttl_seconds: rt.settings.ws_hard_session_max_seconds,
        });
        const twiml = buildTwimlStreamResponse({
          wss_url: `wss://${validatedHost}/v1/voice/ws/${ctx.session_id}`,
          session_id: ctx.session_id,
          stream_token: ephemeralStreamToken,
        });
        return reply.code(200).type("application/xml").send(twiml);
      },
    );
  });

  // Hardened full-duplex WebSocket route registered inside a child plugin after `@fastify/websocket`
  app.register(async (wsApp) => {
    wsApp.get<{
      Params: { session_id: string };
      Querystring: { token?: string };
    }>(
      "/v1/voice/ws/:session_id",
      { websocket: true },
      (socket: WebSocket, request) => {
        const sessionId = request.params.session_id;
        const clientIp = request.ip || "unknown";
        const rawAuth = request.headers["authorization"];
        let token =
          typeof rawAuth === "string" && rawAuth.startsWith("Bearer ")
            ? rawAuth.slice(7).trim()
            : "";
        if (!token && typeof request.query.token === "string") {
          token = request.query.token.trim();
        }

        let guardState: WsConnectionGuardState | null = null;
        let sessionCtx: VoiceSessionContext | null = null;
        let twilioBridge: TwilioMediaStreamBridge | null = null;
        let isTwilioStream = false;
        let initDone = false;
        let preauthFramesSeen = 0;
        let closed = false;
        let preauthTimer: NodeJS.Timeout | undefined;

        const clearPreauthTimer = (): void => {
          if (preauthTimer !== undefined) {
            clearTimeout(preauthTimer);
            preauthTimer = undefined;
          }
        };

        const cleanup = (): void => {
          closed = true;
          clearPreauthTimer();
          if (guardState) {
            rt.ws_governor.releasePending(guardState);
          }
        };

        const safeSend = (payload: string): void => {
          if (!closed && socket.readyState === WebSocket.OPEN) {
            try {
              socket.send(payload);
            } catch {
              cleanup();
            }
          }
        };

        const safeClose = (code: number, reason: string): void => {
          cleanup();
          if (
            socket.readyState === WebSocket.OPEN ||
            socket.readyState === WebSocket.CONNECTING
          ) {
            try {
              socket.close(code, reason);
            } catch {
              // Ignore close errors on already-broken sockets
            }
          }
        };

        // Always attach error & close listeners immediately so broken sockets never crash the process
        socket.on("error", () => {
          cleanup();
        });
        socket.on("close", () => {
          cleanup();
        });

        try {
          guardState = rt.ws_governor.beginHandshake(clientIp);
        } catch (err) {
          const code = err instanceof WsSecurityError ? err.ws_close_code : 1008;
          const tag = err instanceof WsSecurityError ? err.code : "WS_HANDSHAKE_REJECTED";
          safeClose(code, sanitizeWsCloseReason(tag));
          return;
        }

        const handleAuthenticatedTextFrame = async (rawBuf: Buffer): Promise<void> => {
          if (closed || !guardState || !sessionCtx || socket.readyState !== WebSocket.OPEN) {
            return;
          }
          rt.ws_governor.checkLiveSession(guardState, token, {
            session_id: sessionId,
            tenant_id: sessionCtx.tenant_id,
            allow_live_carrier_stream: isTwilioStream,
            is_session_active: () =>
              rt.hasActiveSession(sessionId) && rt.kill_switch.state.allowInboundAiVoice(),
          });
          if (rawBuf.byteLength > rt.settings.ws_preauth_max_payload_bytes) {
            throw new WsSecurityError(
              "WS_PAYLOAD_TOO_LARGE",
              "Payload exceeded limit",
              1009,
            );
          }
          const rawText = rawBuf.toString("utf8");
          const msg = JSON.parse(rawText) as Record<string, unknown>;

          if (isTwilioStream && twilioBridge) {
            const evName = String(msg["event"] ?? "");
            if (!TWILIO_ALLOWED_STREAM_EVENTS.has(evName)) {
              throw new WsSecurityError(
                "UNKNOWN_TWILIO_STREAM_EVENT",
                `Unsupported Twilio stream event ${JSON.stringify(evName)}`,
                1008,
              );
            }
            if (evName === "media") {
              const media = (msg["media"] as Record<string, unknown> | undefined) ?? {};
              const payloadB64 = String(media["payload"] ?? "");
              const ulawBytes = payloadB64 ? Buffer.from(payloadB64, "base64") : Buffer.alloc(0);
              await rt.ingestAudioFrame(sessionId, ulawBytes, {
                src_format: new AudioFormat({
                  codec: AudioCodec.G711_ULAW,
                  sample_rate_hz: 8000,
                }),
                dst_format: new AudioFormat({
                  codec: AudioCodec.PCM16,
                  sample_rate_hz: sessionCtx.audio_format.sample_rate_hz,
                }),
              });
              return;
            }
            const parsedEv = twilioBridge.handleInboundJson(rawText);
            if (parsedEv.event_type === "mark" && parsedEv.mark_name) {
              sessionCtx.playback.acknowledgeCarrierMark(parsedEv.mark_name);
            } else if (parsedEv.event_type === "dtmf") {
              const dtmfObj = (msg["dtmf"] as Record<string, unknown> | undefined) ?? {};
              const digit = String(dtmfObj["digit"] ?? "");
              if (digit) {
                sessionCtx.dtmf.push(digit, Date.now());
              }
            } else if (parsedEv.event_type === "stop") {
              safeClose(1000, sanitizeWsCloseReason("TWILIO_STREAM_STOPPED"));
            }
            return;
          }

          const msgType = String(msg["type"] ?? "");
          CallProtocolAllowlist.validate(msgType);

          if (msgType === "client.ping") {
            safeSend(JSON.stringify({ type: "server.pong", session_id: sessionId }));
          } else if (msgType === "client.text") {
            const out = await rt.processUserTurn(sessionId, {
              utterance: String(msg["text"] ?? ""),
              use_scripted: true,
            });
            safeSend(JSON.stringify({ type: "server.turn", data: out }));
          } else if (msgType === "client.interrupt") {
            const rawPlayed = msg["played_ms"];
            const parsedPlayed = rawPlayed == null ? 0.0 : Number(rawPlayed);
            if (!Number.isFinite(parsedPlayed) || parsedPlayed < 0) {
              throw new WsSecurityError(
                "INVALID_PLAYED_MS",
                "played_ms must be a finite non-negative number",
                1008,
              );
            }
            const res = await rt.handleBargeIn(sessionId, {
              provisional_transcript: String(msg["transcript"] ?? ""),
              played_ms: parsedPlayed,
            });
            safeSend(JSON.stringify({ type: "server.barge_in", data: res }));
          } else if (msgType === "client.mute" || msgType === "client.unmute") {
            const seq = typeof msg["seq"] === "number" && Number.isFinite(msg["seq"]) ? msg["seq"] : 0;
            try {
              const res = sessionCtx.mute.setMuted(msgType === "client.mute", seq);
              rt.control_bus.publish(sessionId, "state_delta", {
                muted: res.is_muted,
                generation: res.generation,
              });
              safeSend(
                JSON.stringify({
                  type: "server.ack",
                  received: msgType,
                  muted: res.is_muted,
                  generation: res.generation,
                }),
              );
            } catch (err) {
              if (err instanceof MuteControlQueueSaturatedError) {
                await rt.closeSession(sessionId).catch(() => undefined);
                safeClose(1008, sanitizeWsCloseReason("MUTE_CONTROL_QUEUE_SATURATED"));
                return;
              }
              throw err;
            }
          } else {
            safeSend(JSON.stringify({ type: "server.ack", received: msgType }));
          }
        };

        const handlePreauthFrame = async (rawBuf: Buffer): Promise<void> => {
          if (closed || !guardState || !sessionCtx || socket.readyState !== WebSocket.OPEN) {
            return;
          }
          const rawText = rawBuf.toString("utf8");
          let msg: Record<string, unknown>;
          try {
            const parsed = JSON.parse(rawText) as unknown;
            if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
              throw new Error("Non-object WS frame");
            }
            msg = parsed as Record<string, unknown>;
          } catch {
            throw new WsSecurityError("WS_AUTH_FAILED", "Invalid pre-auth frame", 4401);
          }

          const evName = typeof msg["event"] === "string" ? msg["event"] : "";
          if (evName === "connected") {
            // Twilio Media Streams protocol greeting before `start` frame; stays bounded by max_pending_frames
            return;
          }
          if (evName === "start") {
            const bridge = new TwilioMediaStreamBridge({
              target_pcm_rate_hz: sessionCtx.audio_format.sample_rate_hz,
            });
            const startEv = bridge.handleInboundJson(rawText);
            const streamToken = (startEv.custom_parameters["stream_token"] ?? "").trim();
            const paramSid = (startEv.custom_parameters["session_id"] ?? "").trim();
            if (paramSid && paramSid !== sessionId) {
              throw new WsSecurityError(
                "WS_AUTH_FAILED",
                "Twilio start session_id mismatch",
                4401,
              );
            }
            const postStartBuffered = rt.ws_governor.authenticate(guardState, streamToken, {
              session_id: sessionId,
              tenant_id: sessionCtx.tenant_id,
            });
            clearPreauthTimer();
            token = streamToken;
            twilioBridge = bridge;
            isTwilioStream = true;
            safeSend(bridge.buildMarkJson("session_authenticated"));
            for (const nextFrame of postStartBuffered) {
              if (closed) break;
              await handleAuthenticatedTextFrame(nextFrame);
            }
            return;
          }

          throw new WsSecurityError(
            "WS_AUTH_FAILED",
            "Missing Bearer token or Twilio start stream_token handshake",
            4401,
          );
        };

        const processFrameSafe = async (rawBuf: Buffer): Promise<void> => {
          if (closed || !guardState || !sessionCtx || socket.readyState !== WebSocket.OPEN) {
            return;
          }
          try {
            if (!guardState.authenticated) {
              await handlePreauthFrame(rawBuf);
            } else {
              await handleAuthenticatedTextFrame(rawBuf);
            }
          } catch (err) {
            if (err instanceof WsSecurityError) {
              safeClose(err.ws_close_code, sanitizeWsCloseReason(err.code, err.message));
            } else {
              safeClose(1011, sanitizeWsCloseReason("WS_INTERNAL_ERROR"));
            }
          }
        };

        const initPromise: Promise<boolean> = (async () => {
          const limiter = getAppRateLimiter(app);
          if (limiter) {
            const routeBucket = normalizeRouteBucket(
              request.routeOptions.url ?? (request.url.split("?")[0] ?? "/"),
            );
            const tenantId = extractRateLimitTenant(request.headers, request.ip || "local");
            const verdict = await limiter.check(tenantId, routeBucket, "WS");
            if (!verdict.allowed) {
              const metrics = getAppMetricsRegistry(app);
              metrics?.inc("meow_rate_limit_rejected_total", 1, {
                labels: {
                  service: rt.settings.service_name,
                  route: routeBucket,
                  reason: verdict.reason,
                },
              });
              safeClose(4429, sanitizeWsCloseReason("RATE_LIMIT_EXCEEDED"));
              return false;
            }
          }

          try {
            sessionCtx = await rt.resolveSession(sessionId);
          } catch {
            safeClose(4404, sanitizeWsCloseReason("SESSION_NOT_FOUND"));
            return false;
          }

          if (token) {
            try {
              const buffered = rt.ws_governor.authenticate(guardState!, token, {
                session_id: sessionId,
                tenant_id: sessionCtx.tenant_id,
              });
              initDone = true;
              for (const frame of buffered) {
                if (closed) break;
                await processFrameSafe(frame);
              }
              return !closed;
            } catch (err) {
              const code = err instanceof WsSecurityError ? err.ws_close_code : 4401;
              const errTag = err instanceof WsSecurityError ? err.code : "WS_AUTH_FAILED";
              safeClose(code, sanitizeWsCloseReason(errTag));
              return false;
            }
          }

          // No header/query token: await bounded Twilio `<Stream>` `start` frame containing `stream_token`
          initDone = true;
          preauthTimer = setTimeout(() => {
            if (!closed && guardState && !guardState.authenticated) {
              safeClose(4401, sanitizeWsCloseReason("WS_AUTH_TIMEOUT"));
            }
          }, 5_000);
          preauthTimer.unref?.();

          while (!closed && guardState && !guardState.authenticated && guardState.pending_frames.length > 0) {
            const frame = guardState.pending_frames.shift()!;
            await processFrameSafe(frame);
          }
          return !closed;
        })().catch(() => {
          safeClose(1011, sanitizeWsCloseReason("WS_INIT_ERROR"));
          return false;
        });

        let messageChain: Promise<void> = initPromise.then(() => undefined);

        socket.on("message", (rawData: WebSocket.RawData) => {
          if (closed || !guardState) return;
          const rawBuf = Buffer.isBuffer(rawData)
            ? rawData
            : Array.isArray(rawData)
              ? Buffer.concat(rawData)
              : Buffer.from(rawData);

          if (!initDone) {
            preauthFramesSeen += 1;
            try {
              if (preauthFramesSeen > rt.ws_governor.max_pending_frames) {
                throw new WsSecurityError(
                  "PREAUTH_FRAME_BUFFER_OVERFLOW",
                  "Too many frames received before authentication completed",
                  1008,
                );
              }
              rt.ws_governor.bufferPreauthFrame(guardState, rawBuf);
            } catch (err) {
              const code = err instanceof WsSecurityError ? err.ws_close_code : 1008;
              const tag = err instanceof WsSecurityError ? err.code : "PREAUTH_BUFFER_REJECTED";
              safeClose(code, sanitizeWsCloseReason(tag));
            }
            return;
          }

          if (!guardState.authenticated) {
            preauthFramesSeen += 1;
            try {
              if (preauthFramesSeen > rt.ws_governor.max_pending_frames) {
                throw new WsSecurityError(
                  "PREAUTH_FRAME_BUFFER_OVERFLOW",
                  "Too many frames received before authentication completed",
                  1008,
                );
              }
              // Enforce pre-auth frame size & count bounds before authentication completes
              rt.ws_governor.bufferPreauthFrame(guardState, rawBuf);
            } catch (err) {
              const code = err instanceof WsSecurityError ? err.ws_close_code : 1008;
              const tag = err instanceof WsSecurityError ? err.code : "PREAUTH_BUFFER_REJECTED";
              safeClose(code, sanitizeWsCloseReason(tag));
              return;
            }
            messageChain = messageChain.then(async () => {
              if (closed || !guardState || guardState.authenticated) return;
              const frame = guardState.pending_frames.shift();
              if (frame) {
                await processFrameSafe(frame);
              }
            });
            return;
          }

          messageChain = messageChain.then(async () => {
            const ready = await initPromise;
            if (!ready || closed) return;
            await processFrameSafe(rawBuf);
          });
        });
      },
    );
  });

  app.post(
    "/v1/admin/kill-switch",
    { preHandler: [requireAdmin] },
    async (request, reply) => {
      const parsed = KillSwitchPayloadSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      let stdLevel: StandardKillSwitchLevel;
      try {
        stdLevel = normalizeKillSwitchLevel({ level: req.level, active: req.active });
      } catch (err) {
        return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
      }
      const level = VOICE_KS_MAP[stdLevel];
      const state = rt.kill_switch.setLevel(level, req.reason || "ops_console");
      return {
        level: state.level,
        reason: state.reason,
        allow_video_or_avatar: state.allowVideoOrAvatar(),
        allow_outbound_or_l2_writes: state.allowOutboundOrL2Writes(),
        allow_inbound_ai_voice: state.allowInboundAiVoice(),
      };
    },
  );

  app.post(
    "/v1/eval/run",
    { preHandler: [requireVoiceAuth] },
    async (request, reply) => {
      const parsed = EvalRunRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const harness = new VoiceEvalHarness(rt.settings);
      return harness.runFullSuite(parsed.data.runs_per_case);
    },
  );

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessVoiceMcp(request, reply, rt);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    await rt.close();
  });

  return app as unknown as MeowVoiceApp;
}
