/**
 * Unified Dual-Protocol Fastify v5 Application (REST+SSE + Stateless Streamable HTTP `/mcp`).
 *
 * Shares a single `ServiceContainer` and handles graceful shutdown on Fastify `onClose`.
 */

import { installStandardHttpGovernance } from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { ZodError } from "zod";

import { runWithRequestContext, type RequestContext } from "../domain/context.js";
import {
  AuthContextError,
  BudgetBlockedError,
  BudgetExceededError,
  KillSwitchActiveError,
  MeowRAGError,
  OptimisticLockConflictError,
  PromptInjectionBlockedError,
  TenantAccessDeniedError,
  ToolSheddedError,
} from "../domain/errors.js";
import { ReceiptVerificationError } from "../security/approval.js";
import {
  BearerAuthVerifier,
  DEFAULT_RESOURCE_AUD,
  registerDnsRebindingGuard,
} from "./auth.js";
import type { ServiceContainer } from "./container.js";
import { buildMcpServer } from "./mcp/server.js";
import { registerRestRoutes } from "./rest/router.js";

function statusCodeForError(exc: MeowRAGError): number {
  if (exc instanceof AuthContextError) {
    return 401;
  }
  if (
    exc instanceof TenantAccessDeniedError ||
    exc instanceof PromptInjectionBlockedError ||
    exc instanceof ReceiptVerificationError
  ) {
    return 403;
  }
  if (exc instanceof OptimisticLockConflictError) {
    return 409;
  }
  if (exc instanceof BudgetExceededError || exc instanceof BudgetBlockedError) {
    return 429;
  }
  if (exc instanceof KillSwitchActiveError || exc instanceof ToolSheddedError) {
    return 503;
  }
  return 500;
}

export interface CreateAppOptions {
  authVerifier?: BearerAuthVerifier | null;
  resourceUrl?: string;
  allowedHosts?: Iterable<string> | null;
  allowedOrigins?: Iterable<string> | null;
  requireMcpAuth?: boolean;
  statelessMcpHttp?: boolean;
  rateLimitRpm?: number | null;
}

export interface MeowRAGApp extends FastifyInstance {
  container: ServiceContainer;
  mcpServer: McpServer;
}

async function handleStatelessMcpRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  options: {
    container: ServiceContainer;
    verifier: BearerAuthVerifier;
    requireAuth: boolean;
  },
): Promise<unknown> {
  const rawAuth = request.headers["authorization"];
  const authHeader = typeof rawAuth === "string" ? rawAuth : null;

  let verifiedCtx: RequestContext | null = null;
  if (!authHeader) {
    if (options.requireAuth) {
      return reply
        .code(401)
        .header(
          "WWW-Authenticate",
          'Bearer resource_metadata="/.well-known/oauth-protected-resource"',
        )
        .header("Cache-Control", "private, no-store")
        .send({
          error: "AUTH_CONTEXT_MISSING",
          message: "Bearer token required for /mcp.",
        });
    }
  } else {
    try {
      verifiedCtx = options.verifier.verifyAuthorizationHeader(authHeader);
    } catch (err) {
      const code = err instanceof MeowRAGError ? err.code : "AUTH_CONTEXT_MISSING";
      const msg =
        err instanceof MeowRAGError
          ? err.safePublicMessage
          : "Authentication context is missing or invalid.";
      return reply
        .code(401)
        .header("Cache-Control", "private, no-store")
        .send({ error: code, message: msg });
    }
  }

  const execMcp = async (): Promise<Response> => {
    const perReqServer = buildMcpServer(options.container);
    const transport = new WebStandardStreamableHTTPServerTransport({
      enableJsonResponse: true,
    });
    await perReqServer.connect(transport);
    try {
      const headers = new Headers();
      for (const [k, v] of Object.entries(request.headers)) {
        const lowerKey = k.toLowerCase();
        if (lowerKey === "content-length" || lowerKey === "transfer-encoding") {
          continue;
        }
        if (typeof v === "string") {
          headers.set(k, v);
        } else if (Array.isArray(v)) {
          headers.set(k, v.join(", "));
        }
      }
      // Ensure Streamable HTTP Accept negotiation works cleanly for JSON/SSE clients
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
      return await transport.handleRequest(webReq);
    } finally {
      await transport.close();
      await perReqServer.close();
    }
  };

  const webResp = verifiedCtx
    ? await runWithRequestContext(verifiedCtx, execMcp)
    : await execMcp();

  reply.code(webResp.status);
  webResp.headers.forEach((value, key) => {
    if (key.toLowerCase() !== "content-length") {
      reply.header(key, value);
    }
  });
  reply.header("Cache-Control", "private, no-store");
  const respText = await webResp.text();
  return reply.send(respText);
}

export function createApp(
  container: ServiceContainer,
  options: CreateAppOptions = {},
): MeowRAGApp {
  const resourceUrl = options.resourceUrl ?? DEFAULT_RESOURCE_AUD;
  const verifier =
    options.authVerifier ?? new BearerAuthVerifier({ expectedAudience: resourceUrl });
  const requireMcpAuth = options.requireMcpAuth ?? true;

  const app = Fastify({ logger: false }) as unknown as MeowRAGApp;
  const mcpServer = buildMcpServer(container);
  app.container = container;
  app.mcpServer = mcpServer;

  // 1. DNS-Rebinding & Origin guard (first onRequest hook)
  registerDnsRebindingGuard(app, {
    allowedHosts: options.allowedHosts,
    allowedOrigins: options.allowedOrigins,
  });

  // 2. Standard HTTP governance (rate-limiting + Prometheus /metrics)
  installStandardHttpGovernance(app, {
    serviceName: "MeowRAG",
    maxRequestsPerMinute: options.rateLimitRpm,
    killSwitchProvider: () =>
      container.control_plane.kill_switch_active ? "global_kill" : "normal",
  });

  // 3. Global sanitized domain & validation error handler
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof MeowRAGError) {
      return reply.code(statusCodeForError(error)).send({
        error: error.code,
        message: error.safePublicMessage,
      });
    }
    if (error instanceof ZodError) {
      return reply.code(422).send({
        error: "VALIDATION_ERROR",
        message: "Request validation failed.",
        issues: error.issues,
      });
    }
    const statusCode =
      typeof (error as { statusCode?: unknown }).statusCode === "number"
        ? ((error as { statusCode: number }).statusCode)
        : 500;
    return reply.code(statusCode).send({
      error: statusCode === 400 ? "BAD_REQUEST" : "INTERNAL_ERROR",
      message:
        statusCode >= 500
          ? "An internal processing error occurred."
          : "Invalid request.",
    });
  });

  // 4. REST + SSE routes
  registerRestRoutes(app, {
    container,
    authVerifier: verifier,
    resourceUrl,
  });

  // 5. Stateless Streamable HTTP `/mcp` & `/mcp/`
  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessMcpRequest(request, reply, {
      container,
      verifier,
      requireAuth: requireMcpAuth,
    });

  app.route({ method: ["GET", "POST", "DELETE"], url: "/mcp", handler: mcpHandler });
  app.route({ method: ["GET", "POST", "DELETE"], url: "/mcp/", handler: mcpHandler });

  // 6. Graceful shutdown hook
  app.addHook("onClose", async () => {
    await container.shutdown();
  });

  return app;
}
