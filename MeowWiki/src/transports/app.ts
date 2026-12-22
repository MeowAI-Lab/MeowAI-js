/**
 * Standalone MeowWiki Dual-Protocol Fastify v5 App (REST+SSE :8020 + Stateless MCP /mcp + A2A Card + OAuth 9728/8707).
 */

import {
  KillSwitchPayloadSchema,
  StandardKillSwitchLevel,
  buildWebRequestFromFastify,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  normalizeKillSwitchLevel,
  registerMcpBearerAuthHook,
  writeWebResponseToFastify,
} from "@meowai/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { ZodError, z } from "zod";

import { runWithRequestContext, type RequestContext } from "../domain/context.js";
import {
  AuthContextError,
  KillSwitchActiveError,
  MeowWikiError,
  OptimisticLockConflictError,
  PromptInjectionBlockedError,
  TenantAccessDeniedError,
  ToolSheddedError,
  WikiPageNotFoundError,
} from "../domain/errors.js";
import { ReceiptVerificationError } from "../security/approval.js";
import { MEOWWIKI_VERSION } from "../version.js";
import { PollutedSessionWritebackError } from "../wiki/multi-view.js";
import type { WikiService } from "../wiki/service.js";
import {
  BearerAuthVerifier,
  DEFAULT_RESOURCE_AUD,
  buildProtectedResourceMetadata,
  registerDnsRebindingGuard,
  resolveRuntimeEnvironment,
} from "./auth.js";
import { buildStandaloneWikiMcpServer } from "./mcp/wiki-server.js";
import { registerWikiRestRoutes } from "./rest/wiki-router.js";

const GLOBAL_KILL_EXEMPT_PREFIXES: readonly string[] = [
  "/healthz",
  "/readyz",
  "/metrics",
  "/.well-known/",
  "/v1/admin/kill-switch",
];

function isGlobalKillExempt(urlPath: string): boolean {
  return GLOBAL_KILL_EXEMPT_PREFIXES.some(
    (prefix) => urlPath === prefix || urlPath.startsWith(prefix),
  );
}

const SheddingPayloadSchema = z
  .object({
    tool_name: z.string().min(1).max(64),
    shed: z.boolean(),
  })
  .strict();

function statusCodeForError(exc: MeowWikiError): number {
  if (exc instanceof AuthContextError) {
    return 401;
  }
  if (
    exc instanceof TenantAccessDeniedError ||
    exc instanceof PromptInjectionBlockedError ||
    exc instanceof ReceiptVerificationError ||
    exc instanceof PollutedSessionWritebackError
  ) {
    return 403;
  }
  if (exc instanceof WikiPageNotFoundError) {
    return 404;
  }
  if (exc instanceof OptimisticLockConflictError) {
    return 409;
  }
  if (exc instanceof KillSwitchActiveError || exc instanceof ToolSheddedError) {
    return 503;
  }
  return 400;
}

export interface CreateWikiAppOptions {
  allowWikiWrite?: boolean;
  authVerifier?: BearerAuthVerifier | null;
  resourceUrl?: string;
  allowedHosts?: Iterable<string> | null;
  allowedOrigins?: Iterable<string> | null;
  requireMcpAuth?: boolean;
  statelessMcpHttp?: boolean;
  maxBodyBytes?: number;
  vaultExportRoot?: string | null;
  rateLimitRpm?: number | null;
  environment?: string | null;
  metricsBearerToken?: string | null;
}

export interface MeowWikiApp extends FastifyInstance {
  wikiService: WikiService;
  mcpServer: McpServer;
}

async function handleStatelessWikiMcp(
  request: FastifyRequest,
  reply: FastifyReply,
  options: {
    wikiService: WikiService;
    allowWikiWrite: boolean;
  },
): Promise<unknown> {
  const verifiedCtx = getMcpAuthPrincipal<RequestContext>(request) ?? null;

  const execMcp = async (): Promise<Response> => {
    const perReqServer = buildStandaloneWikiMcpServer(options.wikiService, {
      allowWikiWrite: options.allowWikiWrite,
    });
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

export function createWikiOnlyApp(
  wikiService: WikiService,
  options: CreateWikiAppOptions = {},
): MeowWikiApp {
  const allowWikiWrite = options.allowWikiWrite ?? false;
  const resourceUrl = options.resourceUrl ?? DEFAULT_RESOURCE_AUD;
  const resolvedEnvironment = resolveRuntimeEnvironment(process.env, {
    explicitEnvironment: options.environment ?? null,
  });
  const verifier =
    options.authVerifier ??
    new BearerAuthVerifier({
      expectedAudience: resourceUrl,
      environment: resolvedEnvironment,
    });
  const maxBodyBytes = options.maxBodyBytes ?? 2_000_000;
  const requireMcpAuth = options.requireMcpAuth ?? true;

  const mcpServer = buildStandaloneWikiMcpServer(wikiService, { allowWikiWrite });

  const app = Fastify({
    logger: false,
    bodyLimit: maxBodyBytes,
  }) as unknown as MeowWikiApp;

  app.decorate("wikiService", wikiService);
  app.decorate("mcpServer", mcpServer);

  // Pre-body Content-Length OOM DoS guard (before body parsing)
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const rawLen = request.headers["content-length"];
    if (typeof rawLen === "string" && /^\d+$/.test(rawLen) && Number(rawLen) > maxBodyBytes) {
      return reply.code(413).send({
        error: "PAYLOAD_TOO_LARGE",
        max_bytes: maxBodyBytes,
      });
    }
    return undefined;
  });

  // DNS-Rebinding + Origin guard
  registerDnsRebindingGuard(app, {
    allowedHosts: options.allowedHosts ?? null,
    allowedOrigins: options.allowedOrigins ?? null,
  });

  // Layer-0 standard governance (/metrics, request-id, rate limit, response security headers)
  installStandardHttpGovernance(app, {
    serviceName: "MeowWiki",
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    killSwitchProvider: () => wikiService.control_plane.kill_switch_level,
    environment: resolvedEnvironment,
    metricsBearerToken: options.metricsBearerToken,
  });

  // Pre-body `/mcp` Bearer authentication hook (runs AFTER rate limiting so floods hit 429,
  // and BEFORE JSON body parsing so unauthenticated malformed JSON returns 401 + WWW-Authenticate).
  registerMcpBearerAuthHook(app, {
    verifier: (authHeader) => verifier.verifyAuthorizationHeader(authHeader),
    requireAuth: requireMcpAuth,
  });

  // Global kill switch enforcement on all non-ops routes (REST + MCP)
  app.addHook("preHandler", async (request: FastifyRequest) => {
    const reqPath = request.url.split("?")[0] ?? "";
    if (!isGlobalKillExempt(reqPath)) {
      wikiService.control_plane.assertServiceAvailable();
    }
  });

  // Unified error handler
  app.setErrorHandler((err: unknown, _request: FastifyRequest, reply: FastifyReply) => {
    if (err instanceof MeowWikiError) {
      return reply.code(statusCodeForError(err)).send({
        error: err.code,
        message: err.safePublicMessage,
        recoverable_hint: err.recoverableHint,
      });
    }
    if (err instanceof ZodError) {
      return reply.code(422).send({
        error: "VALIDATION_ERROR",
        detail: err.issues,
      });
    }
    const fastifyErr = err as { statusCode?: number; code?: string; message?: string };
    if (fastifyErr?.code === "FST_ERR_CTP_BODY_TOO_LARGE" || fastifyErr?.statusCode === 413) {
      return reply.code(413).send({
        error: "PAYLOAD_TOO_LARGE",
        max_bytes: maxBodyBytes,
      });
    }
    if (typeof fastifyErr?.statusCode === "number" && fastifyErr.statusCode >= 400 && fastifyErr.statusCode < 500) {
      return reply.code(fastifyErr.statusCode).send({
        error: fastifyErr.code ?? "BAD_REQUEST",
        message: fastifyErr.message ?? "Bad request.",
      });
    }
    return reply.code(500).send({
      error: "INTERNAL_ERROR",
      message: "An internal processing error occurred.",
    });
  });

  // Ops / Discovery / Admin routes
  app.get("/healthz", async () => ({
    status: "ok",
    service: "MeowWiki",
    version: MEOWWIKI_VERSION,
    mode: "wiki-only",
    allow_wiki_write: allowWikiWrite,
    kill_switch: wikiService.control_plane.kill_switch_level,
    kill_switch_active: wikiService.control_plane.kill_switch_active,
  }));

  app.get("/readyz", async (_request: FastifyRequest, reply: FastifyReply) => {
    const killed =
      wikiService.control_plane.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL ||
      wikiService.control_plane.kill_switch_active;
    const ready = wikiService.ready && !killed;
    return reply.code(ready ? 200 : 503).send({
      status: ready ? "ready" : killed ? "killed" : "draining",
      ready,
      service: "MeowWiki",
      version: MEOWWIKI_VERSION,
      kill_switch: wikiService.control_plane.kill_switch_level,
    });
  });

  app.post("/v1/admin/kill-switch", async (request: FastifyRequest, reply: FastifyReply) => {
    const authHeader =
      typeof request.headers["authorization"] === "string"
        ? request.headers["authorization"]
        : null;
    const ctx = verifier.verifyAuthorizationHeader(authHeader);
    if (!ctx.acl_roles.has("admin")) {
      return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
    }
    const req = KillSwitchPayloadSchema.parse(request.body ?? {});
    let resolved: StandardKillSwitchLevel;
    try {
      resolved = normalizeKillSwitchLevel({
        level: req.level ?? null,
        active: req.active ?? null,
      });
    } catch (err) {
      return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
    }
    wikiService.control_plane.applyStandardLevel(resolved, req.reason, {
      shedLanes: req.shed_lanes,
    });
    return {
      ok: true,
      service: "MeowWiki",
      level: resolved,
      active: resolved !== StandardKillSwitchLevel.NORMAL,
      kill_switch_active: wikiService.control_plane.kill_switch_active,
      reason: wikiService.control_plane.kill_switch_reason || `set_${resolved}`,
      shedded_tools: [...wikiService.control_plane.shedded_tools].sort(),
      updated_by: ctx.user_id,
    };
  });

  app.post("/v1/admin/shedding", async (request: FastifyRequest, reply: FastifyReply) => {
    const authHeader =
      typeof request.headers["authorization"] === "string"
        ? request.headers["authorization"]
        : null;
    const ctx = verifier.verifyAuthorizationHeader(authHeader);
    if (!ctx.acl_roles.has("admin")) {
      return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
    }
    const body = SheddingPayloadSchema.parse(request.body ?? {});
    if (body.shed) {
      wikiService.control_plane.shedTool(body.tool_name);
    } else {
      wikiService.control_plane.restoreTool(body.tool_name);
    }
    return {
      ok: true,
      service: "MeowWiki",
      shedded_tools: [...wikiService.control_plane.shedded_tools].sort(),
    };
  });

  app.get("/.well-known/oauth-protected-resource", async () =>
    buildProtectedResourceMetadata({ resourceUrl }),
  );

  app.get("/.well-known/agent-card.json", async () => ({
    name: "MeowWiki",
    version: MEOWWIKI_VERSION,
    protocol: "a2a/1.0",
    capabilities: [
      "wiki_search",
      "wiki_probe_0llm",
      "wiki_query",
      "wiki_proposals",
      "wiki_saga_rollback",
      "wiki_multi_view",
      "wiki_skill_export",
    ],
    authentication: { schemes: ["Bearer"], credentials_location: "header_only" },
  }));

  // `/v1/wiki/*` REST routes
  registerWikiRestRoutes(app, {
    wikiService,
    authVerifier: verifier,
    vaultExportRoot: options.vaultExportRoot ?? null,
  });

  // Stateless Streamable HTTP `/mcp`
  const mcpHandler = async (request: FastifyRequest, reply: FastifyReply) =>
    handleStatelessWikiMcp(request, reply, {
      wikiService,
      allowWikiWrite,
    });
  app.all("/mcp", mcpHandler);
  app.all("/mcp/*", mcpHandler);

  app.addHook("onClose", async () => {
    await wikiService.shutdown();
  });

  return app;
}
