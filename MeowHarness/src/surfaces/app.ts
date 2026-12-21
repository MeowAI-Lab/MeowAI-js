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
import { registerHarnessRestRoutes } from "./rest-sse.js";
import { MeowHarnessService } from "./service.js";

export interface MeowHarnessApp extends FastifyInstance {
  service: MeowHarnessService;
  mcpServer: McpServer;
}

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  rateLimitRpm?: number | null;
}

async function handleStatelessHarnessMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  service: MeowHarnessService,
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
  service?: MeowHarnessService | null,
  options: CreateAppOptions = {},
): MeowHarnessApp {
  const svc = service ?? new MeowHarnessService();
  const effectiveHosts =
    options.allowedHosts !== undefined && options.allowedHosts !== null
      ? options.allowedHosts
      : resolveAllowedHosts("meowharness");
  const mcpServer = buildMcpServer(svc);

  const app = Fastify({ logger: false }) as unknown as MeowHarnessApp;
  app.service = svc;
  app.mcpServer = mcpServer;

  // Register standard HTTP governance FIRST so unauthenticated /mcp floods hit 429 rate-limiting.
  installStandardHttpGovernance(app, {
    serviceName: "MeowHarness",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    killSwitchProvider: () => svc.control_plane.level,
  });

  // DNS Rebinding Guard: reject untrusted Host headers on all REST & MCP endpoints (fail-closed on empty allowlist).
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"].trim() : "";
    const hostName = rawHost.startsWith("[")
      ? (rawHost.slice(1).split("]")[0]?.trim().toLowerCase() ?? "")
      : (rawHost.split(":")[0]?.trim().toLowerCase() ?? "");
    if (hostName && !effectiveHosts.has(hostName)) {
      return reply.code(403).send(`Forbidden Host '${hostName}'`);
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
