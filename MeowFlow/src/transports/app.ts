/**
 * Unified Fastify v5 + MCP Streamable HTTP app sharing a single lifecycle & DNS Rebinding Guard.
 */

import {
  installStandardHttpGovernance,
  registerMcpBearerAuthHook,
  resolveAllowedHosts,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";

import { buildMcpServer } from "./mcp-server.js";
import { registerFlowRestRoutes } from "./rest-sse.js";
import { MeowFlowService } from "./service.js";

export interface MeowFlowApp extends FastifyInstance {
  service: MeowFlowService;
  mcpServer: McpServer;
}

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  rateLimitRpm?: number | null;
}

async function handleStatelessFlowMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  service: MeowFlowService,
): Promise<unknown> {
  const perReqServer = buildMcpServer(service);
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

  const app = Fastify({ logger: false }) as unknown as MeowFlowApp;
  app.service = svc;
  app.mcpServer = mcpServer;

  // Install HTTP rate-limiting & metrics FIRST so unauthenticated /mcp floods are rate-limited (429).
  installStandardHttpGovernance(app, {
    serviceName: "MeowFlow",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    killSwitchProvider: () => svc.control_plane.level,
  });

  // DNS Rebinding Guard: reject untrusted Host headers on all REST & MCP endpoints (fail-closed even on empty Set).
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"].trim() : "";
    let hostName = "";
    if (rawHost.startsWith("[")) {
      const endBracket = rawHost.indexOf("]");
      hostName = (endBracket > 0 ? rawHost.slice(1, endBracket) : rawHost).trim().toLowerCase();
    } else {
      hostName = rawHost.split(":")[0]?.trim().toLowerCase() ?? "";
    }
    if (hostName && !effectiveHosts.has(hostName)) {
      return reply
        .code(403)
        .send(`Forbidden Host header '${hostName}' (DNS Rebinding Guard)`);
    }
    return undefined;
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
