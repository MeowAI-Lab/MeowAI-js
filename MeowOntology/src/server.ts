/**
 * Thin Fastify v5 REST Service for Standalone MeowOntology (:8050) with HS256 JWT Auth.
 */

import { createHmac, timingSafeEqual } from "node:crypto";

import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z, ZodError } from "zod";

import { OntologyContext } from "./domain/context.js";
import {
  ActionBindingSchema,
  CausalRuleSchema,
  LinkTypeSchema,
  ObjectInstanceSchema,
  ObjectLinkSchema,
  ObjectTypeSchema,
} from "./domain/models.js";
import { OntologyEngine, OntologyPermissionError, OntologyValidationError } from "./engine.js";

export const MEOWONTOLOGY_VERSION = "0.1.0";
export const DEFAULT_DEV_ONTOLOGY_SECRET =
  "meowontology-dev-only-hmac-secret-change-in-production-32b";

function b64UrlEncode(buf: Buffer | string): string {
  return Buffer.from(buf).toString("base64url");
}

function b64UrlDecode(str: string): string {
  return Buffer.from(str, "base64url").toString("utf8");
}

export function issueOntologyJwt(opts: {
  tenantId: string;
  userId: string;
  aclRoles?: readonly string[];
  secret?: string;
  audience?: string;
  ttlSeconds?: number;
}): string {
  const secret = opts.secret ?? DEFAULT_DEV_ONTOLOGY_SECRET;
  const header = b64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64UrlEncode(
    JSON.stringify({
      sub: opts.userId,
      tenant_id: opts.tenantId,
      acl_roles: opts.aclRoles ? [...opts.aclRoles] : ["public"],
      aud: opts.audience ?? "https://meowontology.local/api",
      exp: Math.floor(Date.now() / 1000) + (opts.ttlSeconds ?? 3600),
    }),
  );
  const sig = createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

export function verifyOntologyJwt(
  authorization: string | undefined,
  opts?: { secret?: string; expectedAudience?: string },
): OntologyContext {
  if (!authorization || !authorization.startsWith("Bearer ")) {
    throw new AuthError("Missing Bearer token.");
  }
  const token = authorization.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AuthError("Malformed JWT.");
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const secret = opts?.secret ?? DEFAULT_DEV_ONTOLOGY_SECRET;
  const expectedSig = createHmac("sha256", secret).update(`${headerB64}.${payloadB64}`).digest("base64url");
  const a = Buffer.from(expectedSig, "utf8");
  const b = Buffer.from(sigB64, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new AuthError("Invalid JWT signature.");
  }
  let claims: Record<string, unknown>;
  try {
    claims = JSON.parse(b64UrlDecode(payloadB64)) as Record<string, unknown>;
  } catch {
    throw new AuthError("Invalid JWT payload.");
  }
  if (Number(claims["exp"] ?? 0) < Math.floor(Date.now() / 1000)) {
    throw new AuthError("Expired JWT.");
  }
  const expectedAud = opts?.expectedAudience ?? "https://meowontology.local/api";
  if (expectedAud && claims["aud"] !== undefined && claims["aud"] !== null && claims["aud"] !== expectedAud) {
    throw new AuthError("JWT audience mismatch.");
  }
  const tenantId = String(claims["tenant_id"] ?? "").trim();
  const userId = String(claims["sub"] ?? "").trim();
  if (!tenantId || !userId) {
    throw new AuthError("Missing tenant_id or sub in JWT.");
  }
  const rawRoles = claims["acl_roles"];
  const aclRoles = Array.isArray(rawRoles) ? rawRoles.map((r) => String(r)) : ["public"];
  return new OntologyContext({ tenantId, userId, aclRoles });
}

class AuthError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "AuthError";
  }
}

const SearchPayloadSchema = z
  .object({
    query: z.string().min(1).max(4000),
    top_k: z.number().int().min(1).max(50).default(6),
  })
  .strict();

const TraversePayloadSchema = z
  .object({
    start_object_id: z.string().min(1),
    max_hops: z.number().int().min(0).max(5).default(2),
    link_names: z.array(z.string()).nullable().optional(),
  })
  .strict();

const ActionValidatePayloadSchema = z
  .object({
    action_name: z.string().min(1),
    target_object_id: z.string().min(1),
    params: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();

export function createApp(
  engine?: OntologyEngine,
  opts?: { jwtSecret?: string },
): FastifyInstance {
  const eng = engine ?? new OntologyEngine();
  const jwtSecret = opts?.jwtSecret ?? DEFAULT_DEV_ONTOLOGY_SECRET;
  const app = Fastify({ logger: false });

  function authCtx(req: FastifyRequest): OntologyContext {
    return verifyOntologyJwt(req.headers.authorization, { secret: jwtSecret });
  }

  function handleError(err: unknown, reply: FastifyReply): FastifyReply {
    if (err instanceof AuthError) {
      return reply.code(401).send({ detail: err.message });
    }
    if (err instanceof OntologyPermissionError) {
      return reply.code(403).send({ detail: err.message });
    }
    if (err instanceof OntologyValidationError || err instanceof ZodError) {
      return reply.code(400).send({ detail: err.message });
    }
    return reply.code(500).send({ detail: err instanceof Error ? err.message : String(err) });
  }

  app.get("/healthz", async () => ({
    status: "ok",
    service: "MeowOntology",
    version: MEOWONTOLOGY_VERSION,
  }));

  app.post("/v1/ontology/object-types", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      if (!ctx.aclRoles.has("admin")) {
        return reply.code(403).send({ detail: "Admin role required." });
      }
      return eng.registerObjectType(ObjectTypeSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/link-types", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      if (!ctx.aclRoles.has("admin")) {
        return reply.code(403).send({ detail: "Admin role required." });
      }
      return eng.registerLinkType(LinkTypeSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/objects", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      return eng.upsertObject(ctx, ObjectInstanceSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.get<{ Params: { object_id: string } }>("/v1/ontology/objects/:object_id", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      const obj = eng.getObject(ctx, req.params.object_id);
      if (!obj) {
        return reply.code(404).send({ detail: "Object not found or access denied." });
      }
      return obj;
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/links", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      return eng.upsertLink(ctx, ObjectLinkSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/rules", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      return eng.registerCausalRule(ctx, CausalRuleSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/actions", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      return eng.registerActionBinding(ctx, ActionBindingSchema.parse(req.body));
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/search", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      const body = SearchPayloadSchema.parse(req.body);
      return { hits: eng.search(ctx, body.query, { topK: body.top_k }) };
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/traverse", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      const body = TraversePayloadSchema.parse(req.body);
      return eng.traverse(ctx, body.start_object_id, {
        maxHops: body.max_hops,
        linkNames: body.link_names ?? null,
      });
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.get<{ Params: { object_id: string } }>("/v1/ontology/evaluate/:object_id", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      return {
        object_id: req.params.object_id,
        results: eng.evaluateRules(ctx, req.params.object_id),
      };
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.post("/v1/ontology/actions/validate", async (req, reply) => {
    try {
      const ctx = authCtx(req);
      const body = ActionValidatePayloadSchema.parse(req.body);
      return eng.validateAction(ctx, {
        actionName: body.action_name,
        targetObjectId: body.target_object_id,
        params: body.params,
      });
    } catch (err) {
      return handleError(err, reply);
    }
  });

  app.get("/v1/ontology/schema-hints", async (req, reply) => {
    try {
      authCtx(req);
      return eng.exportSqlSchemaHints();
    } catch (err) {
      return handleError(err, reply);
    }
  });

  return app;
}
