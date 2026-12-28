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
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, {
  type FastifyError,
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
} from "fastify";

import { PolicyDeniedError, WorkflowBlockedError } from "../domain/errors.js";
import type { Principal } from "../domain/models.js";
import { buildMcpServer } from "./mcp-server.js";
import { registerFlowRestRoutes } from "./rest-sse.js";
import { MeowFlowService, NotFoundError } from "./service.js";

export interface MeowFlowApp extends FastifyInstance {
  service: MeowFlowService;
  mcpServer: McpServer;
}

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  rateLimitRpm?: number | null;
  redisUrl?: string | null;
  bodyLimit?: number;
}

function extractHostHeaderHostname(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed || /[\s/\\@?#]/.test(trimmed)) {
    return "";
  }
  try {
    const parsed = new URL(`http://${trimmed}`);
    if (parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) {
      return "";
    }
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  } catch {
    return "";
  }
}

async function handleStatelessFlowMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  service: MeowFlowService,
): Promise<unknown> {
  const principal = getMcpAuthPrincipal<Principal>(request);
  if (!principal) {
    return reply.code(401).send({ detail: "Missing verified MCP authentication principal." });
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
  service?: MeowFlowService | null,
  options: CreateAppOptions = {},
): MeowFlowApp {
  const svc = service ?? new MeowFlowService();
  const effectiveHosts =
    options.allowedHosts !== undefined && options.allowedHosts !== null
      ? options.allowedHosts
      : resolveAllowedHosts("meowflow");
  const mcpServer = buildMcpServer(svc);

  const maxBodyBytes = options.bodyLimit ?? 2_000_000;
  const app = Fastify({
    logger: false,
    bodyLimit: maxBodyBytes,
  }) as unknown as MeowFlowApp;
  app.decorate("service", svc);
  app.decorate("mcpServer", mcpServer);
  registerStreamingBodyLimitHook(app, { maxBodyBytes });

  app.setErrorHandler((err: FastifyError | Error, _request, reply) => {
    if (err instanceof WorkflowBlockedError) {
      return reply.code(409).send({ detail: err.message, code: err.error_code });
    }
    if (err instanceof PolicyDeniedError) {
      return reply.code(403).send({ detail: err.message, code: err.error_code });
    }
    if (err instanceof NotFoundError) {
      return reply.code(404).send({ detail: err.message });
    }
    const statusCode =
      "statusCode" in err && typeof err.statusCode === "number" && err.statusCode >= 400
        ? err.statusCode
        : 500;
    const detail = statusCode >= 500 ? "Internal Server Error" : err.message || "Bad Request";
    return reply.code(statusCode).send({ detail });
  });

  // Preserve raw request body buffer for application/json so HMAC webhook endpoints
  // verify signatures over the exact incoming HTTP bytes (never re-serialized JSON!).
  app.addContentTypeParser(
    "application/json",
    { parseAs: "buffer" },
    (request, body: Buffer, done) => {
      (request as FastifyRequest & { rawBody?: Buffer }).rawBody = body;
      if (body.length === 0) {
        done(null, {});
        return;
      }
      try {
        done(null, JSON.parse(body.toString("utf8")));
      } catch (err) {
        const parseErr = err instanceof Error ? err : new Error("Invalid JSON body");
        (parseErr as Error & { statusCode?: number }).statusCode = 400;
        done(parseErr);
      }
    },
  );

  // Unified DNS Rebinding Host + CORS Origin Guard BEFORE rate-limit/auth/routes.
  // Exempts GET /healthz & GET /readyz for Kubernetes kubelet Pod-IP probes.
  const allowedOrigins = new Set<string>([
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://meowconsole:3000",
    "http://localhost:8010",
    "http://127.0.0.1:8010",
    "http://meowflow:8010",
    "https://meowflow.local",
  ]);
  const extraCorsOrigins = (
    process.env["MEOWFLOW_CORS_ALLOWED_ORIGINS"] ??
    process.env["MEOW_CORS_ALLOWED_ORIGINS"] ??
    ""
  )
    .split(",")
    .map((s) => s.trim().toLowerCase().replace(/\/+$/, ""))
    .filter(Boolean);
  for (const origin of extraCorsOrigins) {
    allowedOrigins.add(origin);
  }

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = request.url.split("?")[0] ?? "/";
    const isKubeProbe =
      request.method.toUpperCase() === "GET" && (reqPath === "/healthz" || reqPath === "/readyz");
    if (isKubeProbe) {
      return undefined;
    }
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : "";
    const hostName = extractHostHeaderHostname(rawHost);
    if (!hostName || !effectiveHosts.has(hostName)) {
      return reply
        .code(403)
        .send(`Forbidden Host header '${hostName || "<missing>"}' (DNS Rebinding Guard)`);
    }
    const rawOrigin =
      typeof request.headers["origin"] === "string" ? request.headers["origin"].trim() : "";
    if (rawOrigin) {
      const normalizedOrigin = rawOrigin.toLowerCase().replace(/\/+$/, "");
      if (!allowedOrigins.has(normalizedOrigin)) {
        return reply
          .code(403)
          .send(`Forbidden Origin header '${rawOrigin}' (CORS / DNS Rebinding Guard)`);
      }
      reply.header("Access-Control-Allow-Origin", rawOrigin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Credentials", "true");
      reply.header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Meow-Tenant-Id, X-Meow-Signature, X-Meow-Timestamp, X-Meow-Turn-Id, X-Meow-Call-Id, X-MeowFlow-Signature, X-MeowFlow-Timestamp, X-MeowFlow-Turn-Id, X-MeowFlow-Call-Id, Last-Event-ID, traceparent");
      reply.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
      if (request.method.toUpperCase() === "OPTIONS") {
        return reply.code(204).send();
      }
    }
    return undefined;
  });

  // Install HTTP rate-limiting & metrics AFTER Host/Origin guard so unauthenticated /mcp floods are rate-limited (429).
  installStandardHttpGovernance(app, {
    serviceName: "MeowFlow",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: options.redisUrl ?? process.env["MEOWFLOW_REDIS_URL"] ?? null,
    environment: svc.environment,
    killSwitchProvider: () => svc.control_plane.level,
  });

  registerMcpBearerAuthHook(app, {
    verifier: (auth) => svc.oauth_config.verifyBearer(auth),
    requireAuth: true,
  });

  registerFlowRestRoutes(app, svc);

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessFlowMcp(request, reply, svc);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    await svc.aclose();
  });

  return app;
}
