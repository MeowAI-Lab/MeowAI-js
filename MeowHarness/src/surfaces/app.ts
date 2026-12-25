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

  const app = Fastify({ logger: false }) as unknown as MeowHarnessApp;
  app.decorate("service", svc);

  // Register standard HTTP governance FIRST so unauthenticated /mcp floods hit 429 rate-limiting.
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

  registerStreamingBodyLimitHook(app, {
    maxBodyBytes: options.maxBodyBytes ?? 2 * 1024 * 1024,
  });

  // DNS Rebinding Guard: reject missing/empty or untrusted Host headers on all REST & MCP endpoints (fail-closed),
  // while exempting GET /healthz and GET /readyz for Kubernetes kubelet Pod-IP probes.
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    if (
      request.method.toUpperCase() === "GET" &&
      (reqPath === "/healthz" || reqPath === "/readyz")
    ) {
      return undefined;
    }
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"].trim() : "";
    let hostName = "";
    if (rawHost.startsWith("[")) {
      const closeIdx = rawHost.indexOf("]");
      if (closeIdx > 1) {
        const rest = rawHost.slice(closeIdx + 1);
        if (rest === "" || /^:\d+$/.test(rest)) {
          hostName = rawHost.slice(1, closeIdx).trim().toLowerCase();
        }
      }
    } else if (rawHost) {
      const colonIdx = rawHost.indexOf(":");
      hostName = (colonIdx === -1 ? rawHost : rawHost.slice(0, colonIdx)).trim().toLowerCase();
    }
    if (!hostName || !effectiveHosts.has(hostName)) {
      return reply.code(403).send(`Forbidden Host '${hostName || "<missing>"}'`);
    }
    return undefined;
  });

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
