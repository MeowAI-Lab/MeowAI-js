/**
 * Unified Fastify v5 + MCP Streamable HTTP app sharing a single lifecycle & DNS Rebinding Guard.
 */

import {
  buildWebRequestFromFastify,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  registerMcpBearerAuthHook,
  registerStreamingBodyLimitHook,
  resolveAllowedHosts,
  writeWebResponseToFastify,
} from "@meowai/core";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";

import type { Principal } from "../domain/models.js";
import { buildMcpServer } from "./mcp-server.js";
import { registerHarnessRestRoutes } from "./rest-sse.js";
import { MeowHarnessService } from "./service.js";

export interface MeowHarnessApp extends FastifyInstance {
  service: MeowHarnessService;
}

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  rateLimitRpm?: number | null;
  maxBodyBytes?: number;
  redisUrl?: string | null;
}

async function handleStatelessHarnessMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  service: MeowHarnessService,
): Promise<unknown> {
  const principal = getMcpAuthPrincipal<Principal>(request);
  if (!principal) {
    return reply.code(401).send({
      error: "AUTH_CONTEXT_MISSING",
      message: "Verified Bearer principal required for /mcp.",
    });
  }
  const perReqServer = buildMcpServer(service, { defaultPrincipal: principal });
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
  service?: MeowHarnessService | null,
  options: CreateAppOptions = {},
): MeowHarnessApp {
  const svc = service ?? new MeowHarnessService();
  const effectiveHosts =
    options.allowedHosts !== undefined && options.allowedHosts !== null
      ? options.allowedHosts
      : resolveAllowedHosts("meowharness");
  const maxBodyBytes = options.maxBodyBytes ?? 2 * 1024 * 1024;
  const corsAllowedOrigins = svc.settings.cors_allowed_origins ?? [];
  const corsAllowCredentials = Boolean(svc.settings.cors_allow_credentials);

  const app = Fastify({ logger: false, bodyLimit: maxBodyBytes }) as unknown as MeowHarnessApp;
  app.decorate("service", svc);

  // 1. Register standard HTTP governance FIRST so unauthenticated /mcp floods hit 429 rate-limiting.
  const metricsBearerToken =
    (
      process.env["MEOWHARNESS_METRICS_BEARER_TOKEN"] ??
      process.env["MEOW_METRICS_BEARER_TOKEN"] ??
      ""
    ).trim() || undefined;
  installStandardHttpGovernance(app, {
    serviceName: "MeowHarness",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    killSwitchProvider: () => svc.control_plane.level,
    environment: svc.settings.environment,
    metricsBearerToken,
    redisUrl: options.redisUrl ?? process.env["REDIS_URL"] ?? null,
  });

  // 2. Streaming body limit hook synchronized with Fastify bodyLimit.
  registerStreamingBodyLimitHook(app, { maxBodyBytes });

  // 3. Unified Host (DNS Rebinding) & CORS/Origin Guard:
  //    - Strict Host parsing via URL (rejects `@`, path, whitespace, non-numeric port).
  //    - Exempts GET /healthz & GET /readyz for Kubernetes kubelet Pod-IP probes.
  //    - Enforces Origin allowlist & sets CORS headers consistently before auth.
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    const method = request.method.toUpperCase();
    const isKubeProbe = method === "GET" && (reqPath === "/healthz" || reqPath === "/readyz");

    if (!isKubeProbe) {
      const rawHost =
        typeof request.headers["host"] === "string" ? request.headers["host"].trim() : "";
      let hostName = "";
      if (
        rawHost &&
        !/[\s/@?#\\]/.test(rawHost)
      ) {
        try {
          const parsed = new URL(`http://${rawHost}`);
          if (parsed.username === "" && parsed.password === "" && parsed.pathname === "/") {
            hostName = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
          }
        } catch {
          hostName = "";
        }
      }
      if (!hostName || !effectiveHosts.has(hostName)) {
        return reply.code(403).send(`Forbidden Host '${hostName || "<missing>"}'`);
      }
    }

    const rawOrigin =
      typeof request.headers["origin"] === "string" ? request.headers["origin"].trim() : "";
    if (rawOrigin) {
      let originAllowed = false;
      if (corsAllowedOrigins.includes("*")) {
        originAllowed = true;
      } else if (corsAllowedOrigins.length > 0) {
        originAllowed = corsAllowedOrigins.includes(rawOrigin);
      } else {
        try {
          const originUrl = new URL(rawOrigin);
          const originHost = originUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase();
          originAllowed = effectiveHosts.has(originHost);
        } catch {
          originAllowed = false;
        }
      }
      if (!originAllowed) {
        return reply.code(403).send({
          error: "FORBIDDEN_ORIGIN",
          detail: `Origin '${rawOrigin}' is not allowed.`,
        });
      }
      const allowOriginHeader =
        corsAllowedOrigins.includes("*") && !corsAllowCredentials ? "*" : rawOrigin;
      reply.header("Access-Control-Allow-Origin", allowOriginHeader);
      reply.header("Vary", "Origin");
      if (corsAllowCredentials && allowOriginHeader !== "*") {
        reply.header("Access-Control-Allow-Credentials", "true");
      }
      if (method === "OPTIONS") {
        reply.header("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS");
        reply.header(
          "Access-Control-Allow-Headers",
          "Authorization,Content-Type,Last-Event-ID,traceparent,X-CSRF-Token",
        );
        return reply.code(204).send();
      }
    }
    return undefined;
  });

  // 4. MCP Bearer auth hook.
  registerMcpBearerAuthHook(app, {
    verifier: (auth) => svc.oauth.verify(auth),
    requireAuth: true,
  });

  registerHarnessRestRoutes(app, svc);

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessHarnessMcp(request, reply, svc);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    await svc.aclose();
  });

  return app;
}
