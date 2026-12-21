/**
 * Fastify v5 Realtime Voice Control & Media Gateway (:8030).
 *
 * Exposes:
 * - `GET  /healthz`                                 (probed by MeowConsole Ops Panel)
 * - `GET  /readyz`                                  (readiness probe)
 * - `GET  /metrics`                                 (Prometheus text 0.0.4 via @meowai/core)
 * - `POST /v1/sessions`                             (create inbound/outbound/WebRTC voice session)
 * - `GET  /v1/sessions`                             (list active/historical voice sessions)
 * - `GET  /v1/sessions/:session_id/stream`          (Audio-Stripped AG-UI 1.0 SSE for MeowConsole)
 * - `POST /v1/sessions/:session_id/turn`            (process audio/text voice turn)
 * - `POST /v1/sessions/:session_id/steer`           (live steer / barge-in / mute control)
 * - `POST /v1/sessions/:session_id/approve`         (HMAC-SHA256 / Ed25519 L2 approval resume)
 * - `POST /v1/sessions/:session_id/abort`           (graceful session abort & cleanup)
 * - `POST /v1/voice/webrtc/offer`                   (Sideband-isolated WebRTC SDP Offer/Answer)
 * - `WS   /v1/voice/ws/:session_id`                 (Hardened full-duplex WS with CallProtocol allowlist)
 * - `POST /v1/telephony/:provider/webhook`          (Twilio/Telnyx/Plivo signed SIP webhook + TwiML)
 * - `POST /v1/admin/kill-switch`                    (3-level Kill Switch matching MeowConsole protocol)
 * - `POST /v1/eval/run`                             (Crawl -> Walk -> Run voice eval suite)
 * - `ALL  /mcp`                                     (Stateless MCP Streamable HTTP with Bearer auth)
 */

import websocket from "@fastify/websocket";
import {
  BearerAuthError,
  extractRateLimitTenant,
  getAppMetricsRegistry,
  getAppRateLimiter,
  installStandardHttpGovernance,
  KillSwitchPayloadSchema,
  makeBearerAdminPreHandler,
  normalizeKillSwitchLevel,
  normalizeRouteBucket,
  registerMcpBearerAuthHook,
  StandardKillSwitchLevel,
  timingSafeEqualStr,
  verifySignedBearerToken,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import WebSocket from "ws";
import { z } from "zod";

import { EngineMode, VoiceSettings } from "../config.js";
import { VoiceEvalHarness } from "../evaluation/runner.js";
import { AudioCodec, AudioFormat, KillSwitchLevel } from "../models.js";
import { MeowVoiceRuntime, SessionNotFoundError } from "../runtime.js";
import { AudioStrippedControlBus } from "../transport/agui-bridge.js";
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
import { buildMcpServer } from "./mcp-server.js";

const CreateSessionRequestSchema = z.object({
  tenant_id: z.string().default("org-default"),
  direction: z.enum(["inbound", "outbound", "webrtc"]).default("webrtc"),
  engine_mode: z.nativeEnum(EngineMode).nullable().optional(),
  codec: z.nativeEnum(AudioCodec).nullable().optional(),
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
  played_ms: z.number().nullable().optional(),
  seq: z.number().int().default(1),
});

const ApproveRequestSchema = z.object({
  ticket_id: z.string(),
  decision: z.enum(["approved", "rejected"]),
  hmac_challenge: z.string(),
  expected_plan_hash: z.string().nullable().optional(),
});

const WebRtcOfferRequestSchema = z.object({
  session_id: z.string(),
  sdp: z.string(),
  preferred_codec: z.nativeEnum(AudioCodec).default(AudioCodec.OPUS_FRAME),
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

export interface MeowVoiceApp extends FastifyInstance {
  runtime: MeowVoiceRuntime;
  mcpServer: McpServer;
}

export interface CreateAppOptions {
  rateLimitRpm?: number | null;
}

const RAW_BODY_STORE = new WeakMap<FastifyRequest, Buffer>();

async function handleStatelessVoiceMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  rt: MeowVoiceRuntime,
): Promise<unknown> {
  const perReqServer = buildMcpServer(rt);
  const transport = new WebStandardStreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  await perReqServer.connect(transport);
  try {
    const headers = new Headers();
    for (const [k, v] of Object.entries(request.headers)) {
      if (typeof v === "string") {
        headers.set(k, v);
      } else if (Array.isArray(v)) {
        headers.set(k, v.join(", "));
      }
    }
    if (!headers.has("accept")) {
      headers.set("accept", "application/json, text/event-stream");
    }
    const host = String(request.headers["host"] ?? "127.0.0.1");
    const url = new URL(request.url, `http://${host}`);
    const method = request.method.toUpperCase();
    const hasBody = method !== "GET" && method !== "HEAD" && request.body !== undefined;
    const rawBuf = RAW_BODY_STORE.get(request);
    const bodyStr = hasBody
      ? rawBuf
        ? rawBuf.toString("utf8")
        : typeof request.body === "string"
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

export function createApp(
  runtime?: MeowVoiceRuntime | null,
  options: CreateAppOptions = {},
): MeowVoiceApp {
  const rt = runtime ?? new MeowVoiceRuntime(new VoiceSettings());
  const mcpServer = buildMcpServer(rt);

  const app = Fastify({ logger: false }) as unknown as MeowVoiceApp;
  app.runtime = rt;
  app.mcpServer = mcpServer;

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
    if (
      timingSafeEqualStr(raw, rt.settings.auth_bearer_token) ||
      timingSafeEqualStr(raw, rt.settings.admin_bearer_token)
    ) {
      return { principal: "meowvoice_static_bearer" };
    }
    verifySignedBearerToken(auth, {
      secret: rt.settings.hitl_hmac_secret,
      expectedAudience: "meowvoice",
    });
    return { principal: "meowvoice_signed_bearer" };
  };

  // Install HTTP rate-limiting & metrics governance BEFORE MCP Bearer auth so unauthenticated /mcp floods hit 429
  installStandardHttpGovernance(app, {
    serviceName: rt.settings.service_name,
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: rt.settings.redis_url,
    killSwitchProvider: () => rt.kill_switch.state.level,
    deferWebsocketRateLimit: true,
  });

  registerMcpBearerAuthHook(app, {
    verifier: verifyMcpBearer,
    requireAuth: true,
  });

  app.register(websocket);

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

  app.get("/readyz", async () => ({
    status: "ready",
    ready: true,
    service: rt.settings.service_name,
    version: VERSION,
    kill_switch: rt.kill_switch.state.level,
  }));

  app.post("/v1/sessions", async (request, reply) => {
    const parsed = CreateSessionRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const req = parsed.data;
    const fmt =
      req.codec != null || req.sample_rate_hz != null
        ? new AudioFormat({
            codec: req.codec ?? AudioCodec.PCM16,
            sample_rate_hz: req.sample_rate_hz ?? 24000,
          })
        : null;

    let ctx;
    try {
      ctx = await rt.createSession({
        tenant_id: req.tenant_id,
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
      initialTurn = await rt.processUserTurn(ctx.session_id, {
        utterance: initialInput,
        use_scripted: true,
        front_brain_delegated: true,
      });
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
  });

  app.get("/v1/sessions", async () => {
    const items = await rt.listSessions();
    return { sessions: items };
  });

  app.get<{
    Params: { session_id: string };
    Querystring: { once?: string };
  }>("/v1/sessions/:session_id/stream", async (request, reply) => {
    const sessionId = request.params.session_id;
    try {
      rt.getSession(sessionId);
    } catch (err) {
      if (err instanceof SessionNotFoundError) {
        return reply.code(404).send({ detail: err.message });
      }
      throw err;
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
    request.raw.once("close", onDisconnect);

    const gen = rt.control_bus.subscribeSse(sessionId, {
      last_event_id: afterSeq,
      signal: abortController.signal,
    });

    try {
      for await (const frame of gen) {
        if (abortController.signal.aborted || reply.raw.writableEnded) break;
        reply.raw.write(frame);
      }
    } finally {
      reply.raw.off("close", onDisconnect);
      request.raw.off("close", onDisconnect);
      if (!abortController.signal.aborted) {
        abortController.abort();
      }
      if (!reply.raw.writableEnded) {
        reply.raw.end();
      }
    }
    return reply;
  });

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/turn",
    async (request, reply) => {
      const parsed = TurnRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      try {
        return await rt.processUserTurn(request.params.session_id, {
          utterance: req.utterance,
          use_scripted: req.use_scripted,
          front_brain_delegated: req.front_brain_delegated,
          silence_elapsed_ms: req.silence_elapsed_ms,
        });
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/steer",
    async (request, reply) => {
      const parsed = SteerRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      const sessionId = request.params.session_id;
      let ctx;
      try {
        ctx = rt.getSession(sessionId);
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }

      if (req.action === "barge_in") {
        return rt.handleBargeIn(sessionId, {
          provisional_transcript: req.text,
          played_ms: req.played_ms ?? null,
        });
      }
      if (req.action === "mute" || req.action === "unmute") {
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
      }
      return rt.processUserTurn(sessionId, { utterance: req.text, use_scripted: true });
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/approve",
    async (request, reply) => {
      const parsed = ApproveRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      let res: Record<string, unknown>;
      try {
        res = await rt.resolveApproval(request.params.session_id, {
          ticket_id: req.ticket_id,
          decision: req.decision,
          hmac_challenge: req.hmac_challenge,
          expected_plan_hash: req.expected_plan_hash ?? null,
        });
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
      if (!res["ok"]) {
        return reply.code(403).send({ detail: String(res["code"] ?? "APPROVAL_REJECTED") });
      }
      return res;
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/abort",
    async (request, reply) => {
      try {
        const summary = await rt.closeSession(request.params.session_id);
        return { aborted: true, session: summary };
      } catch (err) {
        if (err instanceof SessionNotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post("/v1/voice/webrtc/offer", async (request, reply) => {
    const parsed = WebRtcOfferRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const req = parsed.data;
    try {
      const ctx = rt.getSession(req.session_id);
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
  });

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
        let reqHost = (typeof hdrHost === "string" && hdrHost) || validatedHost;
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
        const ctx = await rt.createSession({ direction: "inbound", audio_format: fmt });
        const ephemeralStreamToken = rt.ws_governor.issueEphemeralStreamToken({
          session_id: ctx.session_id,
          ttl_seconds: 300,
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
          token = request.query.token;
        }

        let activeGuard: WsConnectionGuardState | null = null;
        let closed = false;
        const safeSend = (payload: string): void => {
          if (socket.readyState === WebSocket.OPEN) {
            socket.send(payload);
          }
        };
        const safeClose = (code: number, reason: string): void => {
          closed = true;
          if (
            socket.readyState === WebSocket.OPEN ||
            socket.readyState === WebSocket.CONNECTING
          ) {
            socket.close(code, reason);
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
            const guardState = rt.ws_governor.beginHandshake(clientIp);
            rt.ws_governor.authenticate(guardState, token, { session_id: sessionId });
            rt.getSession(sessionId);
            activeGuard = guardState;
            return true;
          } catch (err) {
            const code = err instanceof WsSecurityError ? err.ws_close_code : 4404;
            const errTag = err instanceof WsSecurityError ? err.code : "SESSION_NOT_FOUND";
            safeClose(code, sanitizeWsCloseReason(errTag));
            return false;
          }
        })().catch(() => {
          safeClose(1011, sanitizeWsCloseReason("WS_INIT_ERROR"));
          return false;
        });

        let messageChain: Promise<void> = initPromise.then(() => undefined);

        socket.on("close", () => {
          closed = true;
        });

        socket.on("message", (rawData: WebSocket.RawData) => {
          messageChain = messageChain.then(async () => {
            const ready = await initPromise;
            if (!ready || closed || !activeGuard || socket.readyState !== WebSocket.OPEN) {
              return;
            }
            try {
              const rawText = Buffer.isBuffer(rawData)
                ? rawData.toString("utf8")
                : Array.isArray(rawData)
                  ? Buffer.concat(rawData).toString("utf8")
                  : Buffer.from(rawData).toString("utf8");

              rt.ws_governor.checkLiveSession(activeGuard, token, { session_id: sessionId });
              if (Buffer.byteLength(rawText, "utf8") > rt.settings.ws_preauth_max_payload_bytes) {
                throw new WsSecurityError(
                  "WS_PAYLOAD_TOO_LARGE",
                  "Payload exceeded limit",
                  1009,
                );
              }
              const msg = JSON.parse(rawText) as Record<string, unknown>;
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
                const res = await rt.handleBargeIn(sessionId, {
                  provisional_transcript: String(msg["transcript"] ?? ""),
                  played_ms: Number(msg["played_ms"] ?? 0.0),
                });
                safeSend(JSON.stringify({ type: "server.barge_in", data: res }));
              } else {
                safeSend(JSON.stringify({ type: "server.ack", received: msgType }));
              }
            } catch (err) {
              if (err instanceof WsSecurityError) {
                safeClose(err.ws_close_code, sanitizeWsCloseReason(err.code, err.message));
              } else {
                safeClose(1011, sanitizeWsCloseReason("WS_INTERNAL_ERROR"));
              }
            }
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

  app.post("/v1/eval/run", async (request, reply) => {
    const parsed = EvalRunRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const harness = new VoiceEvalHarness(rt.settings);
    return harness.runFullSuite(parsed.data.runs_per_case);
  });

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessVoiceMcp(request, reply, rt);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    rt.shutdown();
  });

  return app;
}
