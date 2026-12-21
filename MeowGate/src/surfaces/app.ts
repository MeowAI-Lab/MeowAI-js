/**
 * Unified Fastify v5 Application mounting REST + NDJSON + A2A + Stateless MCP (with DNS-Rebinding & Mcp-Method headers).
 */

import {
  installStandardHttpGovernance,
  registerMcpBearerAuthHook,
  resolveAllowedHosts,
  verifySignedBearerToken,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";

import { createStatelessMcpServer } from "./mcp-server.js";
import { DEFAULT_DEV_GATE_HMAC_SECRET, registerGateRestRoutes } from "./rest-and-a2a.js";
import { type MeowGateSidecar, buildDefaultSidecar } from "./sidecar-sdk.js";

export interface CreateAppOptions {
  allowedHosts?: ReadonlySet<string> | null;
  authHmacSecret?: string | null;
  adminBearerToken?: string | null;
  environment?: string | null;
  rateLimitRpm?: number | null;
  maxBodyBytes?: number;
}

export interface MeowGateApp extends FastifyInstance {
  sidecar: MeowGateSidecar;
  mcpServer: McpServer;
}

async function handleStatelessGateMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  sidecar: MeowGateSidecar,
): Promise<unknown> {
  const perReqServer = createStatelessMcpServer(sidecar);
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
    const webReq = new Request(url, {
      method,
      headers,
      body: bodyStr,
    });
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
  sidecar?: MeowGateSidecar | null,
  options: CreateAppOptions = {},
): MeowGateApp {
  const sc = sidecar ?? buildDefaultSidecar();
  const effectiveHosts =
    options.allowedHosts !== undefined && options.allowedHosts !== null
      ? options.allowedHosts
      : resolveAllowedHosts("meowgate");
  const maxBodyBytes = options.maxBodyBytes ?? 2_000_000;
  const mcpServer = createStatelessMcpServer(sc);

  const app = Fastify({
    logger: false,
    bodyLimit: maxBodyBytes,
  }) as unknown as MeowGateApp;

  app.sidecar = sc;
  app.mcpServer = mcpServer;

  // Pre-body Content-Length OOM DoS guard + DNS-Rebinding host check
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : "";
    const hostHdr = rawHost.split(":")[0]?.toLowerCase() ?? "";
    if (effectiveHosts.size > 0 && hostHdr && !effectiveHosts.has(hostHdr)) {
      return reply
        .code(403)
        .send({ detail: `Host '${hostHdr}' blocked (DNS rebinding guard).` });
    }
    const rawLen = request.headers["content-length"];
    if (typeof rawLen === "string" && /^\d+$/.test(rawLen) && Number(rawLen) > maxBodyBytes) {
      return reply.code(413).send({
        detail: `Payload exceeds Pre-Body limit (${maxBodyBytes} bytes).`,
      });
    }
    return undefined;
  });

  // Expose Mcp-Method / Mcp-Name echo headers for gateway observability/rate-limiting (2026-07-28 spec)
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

  const resolvedMcpSecret =
    options.authHmacSecret ?? process.env["MEOWGATE_HMAC_SECRET"] ?? DEFAULT_DEV_GATE_HMAC_SECRET;

  registerMcpBearerAuthHook(app, {
    verifier: (auth) =>
      verifySignedBearerToken(auth, {
        secret: resolvedMcpSecret,
        expectedAudience: "meowgate",
      }),
    requireAuth: true,
  });

  installStandardHttpGovernance(app, {
    serviceName: "MeowGate",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    killSwitchProvider: () =>
      sc.kill_switch.global_kill
        ? "global_kill"
        : sc.kill_switch.shed_lanes.size > 0
          ? "tool_shedding"
          : "normal",
  });

  registerGateRestRoutes(app, sc, {
    maxBodyBytes,
    authHmacSecret: options.authHmacSecret,
    adminBearerToken: options.adminBearerToken,
    environment: options.environment,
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
