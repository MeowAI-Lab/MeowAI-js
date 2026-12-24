/**
 * Unified Dual-Protocol Fastify v5 Application (REST+SSE + Stateless Streamable HTTP `/mcp`).
 *
 * Shares a single `ServiceContainer` and handles graceful shutdown on Fastify `onClose`.
 */

import {
  buildWebRequestFromFastify,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  registerMcpBearerAuthHook,
  writeWebResponseToFastify,
} from "@meowai/core";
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
import { IngestionSecurityError } from "../ingestion/security.js";
import { ReceiptVerificationError } from "../security/approval.js";
import {
  BearerAuthVerifier,
  DEFAULT_RESOURCE_AUD,
  registerDnsRebindingGuard,
  resolveRuntimeEnvironment,
} from "./auth.js";
import type { ServiceContainer } from "./container.js";
import { buildMcpServer } from "./mcp/server.js";
import { registerRestRoutes } from "./rest/router.js";

function statusCodeForError(exc: MeowRAGError): number {
  if (exc instanceof IngestionSecurityError) {
    return 400;
  }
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
  environment?: string | null;
  metricsBearerToken?: string | null;
  maxUploadBytes?: number;
  enableAtomicApis?: boolean;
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
    requireAuth: boolean;
  },
): Promise<unknown> {
  const verifiedCtx = getMcpAuthPrincipal<RequestContext>(request) ?? null;
  if (!verifiedCtx && options.requireAuth) {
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

  const execMcp = async (): Promise<Response> => {
    const perReqServer = buildMcpServer(options.container);
    const transport = new WebStandardStreamableHTTPServerTransport({
      enableJsonResponse: true,
    });
    await perReqServer.connect(transport);
    try {
      const webReq = buildWebRequestFromFastify(request);
      return await transport.handleRequest(webReq);
    } finally {
      await transport.close();
      await perReqServer.close();
    }
  };

  const webResp = verifiedCtx
    ? await runWithRequestContext(verifiedCtx, execMcp)
    : await execMcp();

  reply.header("Cache-Control", "private, no-store");
  return await writeWebResponseToFastify(reply, webResp);
}

export function createApp(
  container: ServiceContainer,
  options: CreateAppOptions = {},
): MeowRAGApp {
  const resourceUrl = options.resourceUrl ?? DEFAULT_RESOURCE_AUD;
  const resolvedEnv = resolveRuntimeEnvironment(process.env, {
    explicitEnvironment: options.environment ?? null,
  });
  const verifier =
    options.authVerifier ??
    new BearerAuthVerifier({
      expectedAudience: resourceUrl,
      environment: resolvedEnv,
    });
  const requireMcpAuth = options.requireMcpAuth ?? true;
  const maxUploadBytes = Math.max(256, Math.trunc(options.maxUploadBytes ?? 20 * 1024 * 1024));

  const baseApp = Fastify({ logger: false });
  baseApp.addContentTypeParser(
    "multipart/form-data",
    { parseAs: "buffer", bodyLimit: maxUploadBytes + 262_144 },
    (_req, body, done) => {
      done(null, body);
    },
  );
  const mcpServer = buildMcpServer(container);
  baseApp.decorate("container", container);
  baseApp.decorate("mcpServer", mcpServer);
  const app = baseApp as unknown as MeowRAGApp;

  // 1. DNS-Rebinding & Origin guard (first onRequest hook; exempts GET /healthz & /readyz Host for K8s probes)
  registerDnsRebindingGuard(app, {
    allowedHosts: options.allowedHosts,
    allowedOrigins: options.allowedOrigins,
  });

  // 2. Standard HTTP governance (rate-limiting + Prometheus /metrics) MUST run BEFORE `/mcp` auth
  //    so unauthenticated `/mcp` floods hit 429 instead of bypassing rate limits with 401.
  installStandardHttpGovernance(app, {
    serviceName: "MeowRAG",
    maxRequestsPerMinute: options.rateLimitRpm,
    killSwitchProvider: () => container.control_plane.kill_switch_level,
    environment: resolvedEnv,
    metricsBearerToken: options.metricsBearerToken,
  });

  // 3. Authenticate `/mcp` onRequest (AFTER rate limiting and BEFORE body parsing) using @meowai/core hook
  registerMcpBearerAuthHook(app, {
    requireAuth: requireMcpAuth,
    mcpPrefix: "/mcp",
    resourceMetadataPath: "/.well-known/oauth-protected-resource",
    verifier: (authHeader) => verifier.verifyAuthorizationHeader(authHeader),
  });

  // 4. Global sanitized domain & validation error handler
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

  // 5. REST + SSE routes
  registerRestRoutes(app, {
    container,
    authVerifier: verifier,
    resourceUrl,
    maxUploadBytes,
    enableAtomicApis: options.enableAtomicApis ?? true,
  });

  // 6. Stateless Streamable HTTP `/mcp` & `/mcp/`
  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessMcpRequest(request, reply, {
      container,
      requireAuth: requireMcpAuth,
    });

  app.route({ method: ["GET", "POST", "DELETE"], url: "/mcp", handler: mcpHandler });
  app.route({ method: ["GET", "POST", "DELETE"], url: "/mcp/", handler: mcpHandler });

  // 7. Graceful shutdown hook
  app.addHook("onClose", async () => {
    await container.shutdown();
  });

  return app;
}
