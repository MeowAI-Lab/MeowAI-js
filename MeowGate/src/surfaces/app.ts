/**
 * Unified Fastify v5 Application mounting REST + NDJSON + A2A + Stateless MCP (with DNS-Rebinding & Mcp-Method headers).
 */

import {
  buildWebRequestFromFastify,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  isDevEnvironment,
  registerMcpBearerAuthHook,
  registerStreamingBodyLimitHook,
  resolveAllowedHosts,
  validateProductionSecret,
  verifySignedBearerToken,
  writeWebResponseToFastify,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";

import { type Principal, createPrincipal } from "../domain/models.js";
import { createStatelessMcpServer } from "./mcp-server.js";
import {
  registerGateRestRoutes,
  resolveGateEnvironment,
  resolveGateHmacSecret,
} from "./rest-and-a2a.js";
import { type MeowGateSidecar, buildDefaultSidecar } from "./sidecar-sdk.js";

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  authHmacSecret?: string | null;
  adminBearerToken?: string | null;
  metricsBearerToken?: string | null;
  environment?: string | null;
  rateLimitRpm?: number | null;
  redisUrl?: string | null;
  maxBodyBytes?: number;
}

export interface MeowGateApp extends FastifyInstance {
  sidecar: MeowGateSidecar;
  mcpServer: McpServer;
}

function extractHostHeaderHostname(rawHost: string | string[] | undefined): string | null {
  if (Array.isArray(rawHost) || typeof rawHost !== "string") {
    return null;
  }
  const headerVal = rawHost.trim();
  if (!headerVal) {
    return null;
  }
  // Reject userinfo, path, query, fragment, backslash, or whitespace in Host header
  if (/[@/?#\\\s]/.test(headerVal)) {
    return null;
  }
  try {
    const parsed = new URL(`http://${headerVal}`);
    if (
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return null;
    }
    const hostname = parsed.hostname
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "");
    return hostname || null;
  } catch {
    return null;
  }
}

async function handleStatelessGateMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  sidecar: MeowGateSidecar,
): Promise<unknown> {
  const principal = getMcpAuthPrincipal<Principal>(request);
  if (!principal) {
    return reply.code(401).send({
      error: "AUTH_CONTEXT_MISSING",
      message: "Verified Bearer principal required for /mcp.",
    });
  }
  const perReqServer = createStatelessMcpServer(sidecar, principal);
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
  sidecar?: MeowGateSidecar | null,
  options: CreateAppOptions = {},
): MeowGateApp {
  const sc = sidecar ?? buildDefaultSidecar();
  const rawHosts =
    options.allowedHosts !== undefined && options.allowedHosts !== null
      ? options.allowedHosts
      : resolveAllowedHosts("meowgate");
  const effectiveHosts = new Set<string>(
    [...rawHosts].map((h) => h.trim().toLowerCase()).filter(Boolean),
  );
  const resolvedEnv = resolveGateEnvironment(options.environment);
  const maxBodyBytes = options.maxBodyBytes ?? 2_000_000;
  const mcpServer = createStatelessMcpServer(sc);

  const app = Fastify({
    logger: false,
    bodyLimit: maxBodyBytes,
  }) as unknown as MeowGateApp;

  app.decorate("sidecar", sc);
  app.decorate("mcpServer", mcpServer);

  // DNS-Rebinding host check (fail-closed on empty allowlist;
  // exempts GET /healthz & GET /readyz for Kubernetes kubelet Pod-IP probes).
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = request.url.split("?")[0] ?? "/";
    const isKubeProbe =
      request.method.toUpperCase() === "GET" && (reqPath === "/healthz" || reqPath === "/readyz");
    if (!isKubeProbe) {
      const hostHdr = extractHostHeaderHostname(request.headers["host"]);
      if (effectiveHosts.size === 0 || !hostHdr || !effectiveHosts.has(hostHdr)) {
        return reply
          .code(403)
          .send({ detail: `Host '${hostHdr ?? "<empty>"}' blocked (DNS rebinding guard).` });
      }
    }
    return undefined;
  });

  // Streaming body cap defending against both Content-Length and chunked OOM DoS (HTTP 413).
  registerStreamingBodyLimitHook(app, { maxBodyBytes });

  // Expose Mcp-Method / Mcp-Name echo headers + CORS headers (with traceparent & X-Audience)
  const rawCorsOrigins =
    process.env["MEOWGATE_CORS_ORIGINS"] ??
    process.env["MEOW_CORS_ORIGINS"] ??
    (isDevEnvironment(resolvedEnv) ? "http://localhost:3000,http://127.0.0.1:3000" : "");
  const allowedCorsOrigins = new Set(
    rawCorsOrigins
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const corsAllowHeaders =
    "Authorization, Content-Type, traceparent, X-Audience, X-Meow-Tenant-Id, Mcp-Method, Mcp-Name";
  const corsExposeHeaders = "traceparent, X-Observed-mcp-method, X-Observed-mcp-name";

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const origin = typeof request.headers["origin"] === "string" ? request.headers["origin"].trim() : "";
    if (origin && (allowedCorsOrigins.has("*") || allowedCorsOrigins.has(origin))) {
      reply.header("Access-Control-Allow-Origin", origin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      reply.header("Access-Control-Allow-Headers", corsAllowHeaders);
      reply.header("Access-Control-Expose-Headers", corsExposeHeaders);
    }
    if (request.method.toUpperCase() === "OPTIONS") {
      return reply.code(204).send();
    }
    return undefined;
  });

  app.addHook("onSend", async (request: FastifyRequest, reply: FastifyReply, payload) => {
    const reqPath = request.url.split("?")[0] ?? "";
    if (reqPath === "/mcp" || reqPath.startsWith("/mcp/")) {
      for (const hdr of ["mcp-method", "mcp-name"] as const) {
        const val = request.headers[hdr];
        if (typeof val === "string" && val) {
          reply.header(`X-Observed-${hdr}`, val);
        }
      }
    }
    return payload;
  });

  // Install standard HTTP governance (rate-limiting & Prometheus metrics) BEFORE MCP bearer auth hook!
  const effectiveRedisUrl =
    options.redisUrl ??
    (process.env["MEOWGATE_REDIS_URL"]?.trim() || process.env["REDIS_URL"]?.trim() || null);
  installStandardHttpGovernance(app, {
    serviceName: "MeowGate",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: effectiveRedisUrl,
    metricsBearerToken: options.metricsBearerToken,
    environment: resolvedEnv,
    killSwitchProvider: () => sc.kill_switch.level,
  });

  const resolvedMcpSecret = resolveGateHmacSecret(options.authHmacSecret);
  validateProductionSecret(resolvedMcpSecret, {
    fieldName: "MEOWGATE_HMAC_SECRET",
    environment: resolvedEnv,
  });

  registerMcpBearerAuthHook(app, {
    verifier: (auth) => {
      const claims = verifySignedBearerToken(auth, {
        secret: resolvedMcpSecret,
        expectedAudience: "meowgate",
      });
      return createPrincipal({
        tenant_id: claims.tenant_id,
        user_id: claims.user_id,
        roles: claims.roles,
        scopes: claims.scopes,
      });
    },
    requireAuth: true,
  });

  registerGateRestRoutes(app, sc, {
    maxBodyBytes,
    authHmacSecret: options.authHmacSecret,
    adminBearerToken: options.adminBearerToken,
    metricsBearerToken: options.metricsBearerToken,
    environment: resolvedEnv,
  });

  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessGateMcp(request, reply, sc);
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    await sc.aclose();
  });

  return app;
}
