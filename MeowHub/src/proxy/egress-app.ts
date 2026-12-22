/**
 * Independent Zero-Credential Outbound Egress Proxy Fastify Server (:8041).
 */

import {
  installStandardHttpGovernance,
  isDevEnvironment,
  pinnedFetch,
  resolveAllowedHosts,
  resolveStrictEnvironment,
  timingSafeEqualStr,
} from "@meowai/core";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z } from "zod";

import { VERSION } from "../version.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "./credential-broker.js";
import { EightEncodingStreamRedactor, scrubUrlsForLogs } from "./dlp-redactor.js";
import {
  DialTimeDnsPinningGuard,
  type PinnedDialTarget,
  SsrfBlockedError,
} from "./ssrf-dns.js";

const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap

const SCRUBBED_RESP_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "set-cookie",
]);

const DEFAULT_ALLOWED_DOMAINS = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "api.github.com",
  "s3.cn-shanghai.amazonaws.com",
] as const;

const DEV_STATIC_RESOLVER_OVERRIDE: Readonly<Record<string, string[]>> = Object.freeze({
  "api.openai.com": ["104.18.7.192"],
  "api.anthropic.com": ["160.79.104.10"],
  "generativelanguage.googleapis.com": ["142.250.72.202"],
  "api.github.com": ["140.82.121.6"],
  "s3.cn-shanghai.amazonaws.com": ["52.219.88.10"],
});

export class EgressResponseTooLargeError extends Error {
  public constructor(maxBytes: number) {
    super(`UPSTREAM_RESPONSE_EXCEEDS_LIMIT:${maxBytes}`);
    this.name = "EgressResponseTooLargeError";
  }
}

function extractHostName(rawHost: string | undefined): string {
  if (typeof rawHost !== "string") return "";
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1) return "";
    const rest = trimmed.slice(closeIdx + 1);
    if (rest !== "" && !/^:\d+$/.test(rest)) return "";
    return trimmed.slice(1, closeIdx);
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx === 0) return "";
  return (colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx)).replace(/\.+$/, "");
}

async function readResponseTextCapped(resp: Response, maxBytes: number): Promise<string> {
  const clHeader = resp.headers.get("content-length");
  if (clHeader !== null) {
    const declared = Number.parseInt(clHeader.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await resp.body?.cancel().catch(() => undefined);
      throw new EgressResponseTooLargeError(maxBytes);
    }
  }
  if (!resp.body) {
    return "";
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new EgressResponseTooLargeError(maxBytes);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

const RegisterBindingRequestSchema = z.object({
  binding_id: z.string().min(1),
  real_secret: z.string(),
  allowed_host: z.string().min(1),
  allowed_path_prefix: z.string().default("/"),
  allowed_methods: z.array(z.string()).default(["GET", "POST"]),
  allow_body_substitution: z.boolean().default(false),
  aws_region: z.string().nullable().optional(),
  aws_service: z.string().nullable().optional(),
  aws_access_key_id: z.string().nullable().optional(),
  placeholder: z.string().min(24).optional(),
});

const RegisterTunnelTokenSchema = z.object({
  token: z.string().min(8),
});

const ForwardEgressRequestSchema = z.object({
  method: z.string().default("POST"),
  url: z.string(),
  headers: z.record(z.string(), z.string()).default({}),
  body_text: z.string().default(""),
  simulate_upstream_response: z.string().nullable().optional(),
  timeout_seconds: z.number().gt(0).lte(120).default(30.0),
});

export interface EgressUpstreamResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly text: string;
}

export type EgressHttpFetcher = (input: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Buffer;
  timeout_ms: number;
  pinned: PinnedDialTarget;
  max_response_bytes: number;
}) => Promise<EgressUpstreamResponse>;

export interface EgressProxyApp extends FastifyInstance {
  dnsGuard: DialTimeDnsPinningGuard;
  broker: ZeroCredentialBroker;
  dlp: EightEncodingStreamRedactor;
  liveForward: boolean;
  registerTunnelToken(token: string): void;
  revokeTunnelToken(token: string): void;
}

export interface CreateEgressProxyAppOptions {
  dns_guard?: DialTimeDnsPinningGuard | null;
  broker?: ZeroCredentialBroker | null;
  redactor?: EightEncodingStreamRedactor | null;
  http_fetcher?: EgressHttpFetcher | null;
  live_forward?: boolean | null;
  control_token?: string | null;
  tunnel_tokens?: Iterable<string> | null;
  tunnel_token_validator?: ((token: string) => boolean) | null;
  allowed_hosts?: readonly string[] | null;
  rateLimitRpm?: number | null;
  redis_url?: string | null;
  max_response_bytes?: number;
  max_bindings?: number;
  max_body_bytes?: number;
  production_mode?: boolean;
}

export async function defaultLiveFetcher(input: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Buffer;
  timeout_ms: number;
  pinned: PinnedDialTarget;
  max_response_bytes: number;
}): Promise<EgressUpstreamResponse> {
  const hasBody =
    input.method.toUpperCase() !== "GET" &&
    input.method.toUpperCase() !== "HEAD" &&
    input.body.byteLength > 0;
  const { response: resp, close } = await pinnedFetch(input.url, {
    method: input.method,
    headers: input.headers,
    body: hasBody ? new Uint8Array(input.body) : undefined,
    timeoutMs: Math.max(1, Math.round(input.timeout_ms)),
    redirect: "manual",
    pinnedTarget: input.pinned,
  });
  try {
    const headers: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      headers[k] = v;
    });
    const text = await readResponseTextCapped(resp, input.max_response_bytes);
    return {
      status: resp.status,
      headers,
      text,
    };
  } finally {
    await close();
  }
}

export function createEgressProxyApp(options: CreateEgressProxyAppOptions = {}): EgressProxyApp {
  const rawProfile = (process.env["MEOWHUB_PROFILE"] ?? "").trim().toLowerCase();
  const strictEnv = resolveStrictEnvironment("MEOWHUB", process.env, { fallbackToMeow: true });
  const effectiveEnv =
    options.production_mode === true || rawProfile === "production"
      ? "production"
      : options.production_mode === false
        ? "dev"
        : strictEnv;
  const isProd = options.production_mode ?? !isDevEnvironment(effectiveEnv);

  const guard =
    options.dns_guard ??
    new DialTimeDnsPinningGuard({
      allowedDomains: [...DEFAULT_ALLOWED_DOMAINS],
      resolverOverride: isProd ? {} : { ...DEV_STATIC_RESOLVER_OVERRIDE },
    });
  const credBroker =
    options.broker ??
    new ZeroCredentialBroker({
      ...(options.max_bindings !== undefined ? { max_bindings: options.max_bindings } : {}),
      ...(options.max_body_bytes !== undefined ? { max_body_bytes: options.max_body_bytes } : {}),
    });
  const dlp = options.redactor ?? new EightEncodingStreamRedactor();
  const bindingSecrets = new Map<string, string>();
  const envMode = (process.env["MEOWHUB_PROXY_FORWARD_MODE"] ?? (isProd ? "live" : "simulate"))
    .trim()
    .toLowerCase();
  const useLiveHttp =
    options.live_forward !== undefined && options.live_forward !== null
      ? options.live_forward
      : options.http_fetcher != null || envMode === "live";
  const fetcher = options.http_fetcher ?? defaultLiveFetcher;
  const maxResponseBytes = Math.max(
    1024,
    options.max_response_bytes ?? DEFAULT_MAX_RESPONSE_BYTES,
  );

  const controlToken = (
    options.control_token ??
    process.env["MEOWHUB_PROXY_CONTROL_TOKEN"] ??
    process.env["MEOWHUB_ADMIN_BEARER_TOKEN"] ??
    (isProd ? "" : "meowhub-dev-admin-token")
  ).trim();

  const MAX_TUNNEL_TOKENS = 4096;
  const tunnelTokens = new Set<string>();
  const addTunnelTokenBounded = (tok: string): void => {
    const cleaned = tok.trim();
    if (!cleaned) return;
    if (tunnelTokens.has(cleaned)) return;
    while (tunnelTokens.size >= MAX_TUNNEL_TOKENS) {
      const oldest = tunnelTokens.values().next().value;
      if (oldest === undefined) break;
      tunnelTokens.delete(oldest);
    }
    tunnelTokens.add(cleaned);
  };
  for (const tok of options.tunnel_tokens ?? []) {
    addTunnelTokenBounded(tok);
  }
  const tunnelValidator = options.tunnel_token_validator ?? null;

  const isValidControlToken = (candidate: string): boolean =>
    Boolean(controlToken) && Boolean(candidate) && timingSafeEqualStr(candidate, controlToken);

  const isValidTunnelToken = (candidate: string): boolean => {
    if (!candidate) return false;
    for (const allowed of tunnelTokens) {
      if (timingSafeEqualStr(candidate, allowed)) return true;
    }
    return tunnelValidator ? tunnelValidator(candidate) : false;
  };

  const extractBearer = (request: FastifyRequest): string | null => {
    const raw = request.headers["authorization"];
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (!trimmed.toLowerCase().startsWith("bearer ")) return "";
    return trimmed.slice(7).trim();
  };

  const requireControlPlaneAuth = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> => {
    const token = extractBearer(request);
    if (token === null) {
      reply.code(401).send({ detail: "PROXY_CONTROL_AUTH_REQUIRED" });
      return reply;
    }
    if (!isValidControlToken(token)) {
      reply.code(403).send({ detail: "INVALID_PROXY_CONTROL_TOKEN" });
      return reply;
    }
  };

  const requireForwardAuth = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> => {
    const rawTunnel = request.headers["x-meowhub-tunnel-token"];
    const tunnelHdr = typeof rawTunnel === "string" ? rawTunnel.trim() : null;
    const bearer = extractBearer(request);

    if (tunnelHdr === null && bearer === null) {
      reply.code(401).send({ detail: "PROXY_FORWARD_AUTH_REQUIRED" });
      return reply;
    }
    if (bearer !== null && (isValidControlToken(bearer) || isValidTunnelToken(bearer))) {
      return;
    }
    if (tunnelHdr !== null && isValidTunnelToken(tunnelHdr)) {
      return;
    }
    reply.code(403).send({ detail: "INVALID_PROXY_FORWARD_TOKEN" });
    return reply;
  };

  const allowedHosts = resolveAllowedHosts("meowhub-proxy", {
    extraHosts: ["meowhub", ...(options.allowed_hosts ?? [])],
    envVars: ["MEOWHUB_PROXY_ALLOWED_HOSTS", "MEOWHUB_ALLOWED_HOSTS", "MEOW_ALLOWED_HOSTS"],
  });

  const app = Fastify({ logger: false }) as unknown as EgressProxyApp;
  app.decorate("dnsGuard", guard);
  app.decorate("broker", credBroker);
  app.decorate("dlp", dlp);
  app.decorate("liveForward", useLiveHttp);
  app.decorate("registerTunnelToken", (token: string) => {
    addTunnelTokenBounded(token);
  });
  app.decorate("revokeTunnelToken", (token: string) => {
    tunnelTokens.delete(token.trim());
  });

  // Fail-closed Host allowlist guard (anti-DNS-rebinding), exempting K8s kubelet probes
  app.addHook("onRequest", async (request, reply) => {
    const pathOnly = (request.url ?? "").split("?", 1)[0];
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (pathOnly === "/healthz" || pathOnly === "/readyz")
    ) {
      return undefined;
    }
    const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : "";
    const hostName = extractHostName(rawHost);
    if (!hostName || !allowedHosts.has(hostName)) {
      return reply.code(403).send({ detail: "UNTRUSTED_HOST_HEADER" });
    }
    return undefined;
  });

  installStandardHttpGovernance(app, {
    serviceName: "meowhub-egress-proxy",
    environment: effectiveEnv,
    maxRequestsPerMinute: options.rateLimitRpm ?? null,
    redisUrl: options.redis_url ?? null,
  });

  app.get("/healthz", async () => ({
    status: "ok",
    service: "meowhub-egress-proxy",
    version: VERSION,
    allow_redirects: false,
    live_forward: useLiveHttp,
    allowed_domains_count: guard.allowedDomains.size,
  }));

  app.get("/readyz", async () => ({
    status: "ready",
    ready: true,
    service: "meowhub-egress-proxy",
    version: VERSION,
  }));

  app.post(
    "/proxy/bindings",
    { preHandler: [requireControlPlaneAuth] },
    async (request, reply) => {
      const parsed = RegisterBindingRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;
      try {
        const b = credBroker.registerBinding({
          binding_id: req.binding_id,
          real_secret: req.real_secret,
          allowed_host: req.allowed_host,
          allowed_path_prefix: req.allowed_path_prefix,
          allowed_methods: req.allowed_methods,
          allow_body_substitution: req.allow_body_substitution,
          aws_region: req.aws_region ?? null,
          aws_service: req.aws_service ?? null,
          aws_access_key_id: req.aws_access_key_id ?? null,
          placeholder: req.placeholder ?? null,
        });
        const prevSecret = bindingSecrets.get(req.binding_id);
        if (prevSecret !== undefined && typeof dlp.unregisterSecret === "function") {
          dlp.unregisterSecret(prevSecret);
        }
        dlp.registerSecret(req.real_secret);
        bindingSecrets.set(req.binding_id, req.real_secret);
        return {
          binding_id: b.binding_id,
          placeholder: b.placeholder,
          allowed_host: b.allowed_host,
          allowed_path_prefix: b.allowed_path_prefix,
        };
      } catch (err) {
        if (err instanceof CredentialBrokerError) {
          return reply.code(400).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.delete<{ Params: { binding_id: string } }>(
    "/proxy/bindings/:binding_id",
    { preHandler: [requireControlPlaneAuth] },
    async (request) => {
      const bindingId = request.params.binding_id;
      credBroker.revokeBinding(bindingId);
      const oldSecret = bindingSecrets.get(bindingId);
      if (oldSecret !== undefined) {
        bindingSecrets.delete(bindingId);
        if (typeof dlp.unregisterSecret === "function") {
          dlp.unregisterSecret(oldSecret);
        }
      }
      return { ok: true, binding_id: bindingId, revoked: true };
    },
  );

  app.post(
    "/proxy/tunnels",
    { preHandler: [requireControlPlaneAuth] },
    async (request, reply) => {
      const parsed = RegisterTunnelTokenSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      app.registerTunnelToken(parsed.data.token);
      return { ok: true, registered: true };
    },
  );

  app.post(
    "/proxy/tunnels/revoke",
    { preHandler: [requireControlPlaneAuth] },
    async (request, reply) => {
      const parsed = RegisterTunnelTokenSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      app.revokeTunnelToken(parsed.data.token);
      return { ok: true, revoked: true };
    },
  );

  app.delete<{ Params: { token: string } }>(
    "/proxy/tunnels/:token",
    { preHandler: [requireControlPlaneAuth] },
    async (request) => {
      app.revokeTunnelToken(request.params.token);
      return { ok: true, revoked: true };
    },
  );

  app.post(
    "/proxy/forward",
    { preHandler: [requireForwardAuth] },
    async (request, reply) => {
      const parsed = ForwardEgressRequestSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const req = parsed.data;

      if (req.simulate_upstream_response != null && (useLiveHttp || isProd)) {
        return reply.code(403).send({
          detail: "SIMULATE_UPSTREAM_DISABLED_IN_LIVE_MODE",
        });
      }

      let pinned: PinnedDialTarget;
      let transformed;
      let rawQuery = "";
      try {
        pinned = await guard.validateAndPinAsync(req.url, {
          hostHeader: req.headers["Host"] ?? req.headers["host"] ?? null,
          allowHttpPlain: false,
        });
        try {
          rawQuery = new URL(req.url).search.replace(/^\?/, "");
        } catch {
          rawQuery = "";
        }
        transformed = credBroker.transformOutboundRequest({
          method: req.method,
          host: pinned.hostname,
          path: pinned.path,
          query: rawQuery,
          port: pinned.port,
          headers: req.headers,
          body: Buffer.from(req.body_text, "utf8"),
        });
      } catch (err) {
        if (err instanceof SsrfBlockedError || err instanceof CredentialBrokerError) {
          return reply.code(403).send({ detail: err.message });
        }
        throw err;
      }

      let statusCode = 200;
      let upstreamForwarded = false;
      const safeRespHeaders: Record<string, string> = {};
      let rawResponse: string;

      if (req.simulate_upstream_response != null) {
        rawResponse = req.simulate_upstream_response;
      } else if (useLiveHttp) {
        const outboundHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(transformed.headers)) {
          if (k.toLowerCase() !== "accept-encoding") {
            outboundHeaders[k] = v;
          }
        }
        outboundHeaders["Accept-Encoding"] = pinned.safe_accept_encoding;
        let upstreamResp: EgressUpstreamResponse;
        try {
          upstreamResp = await fetcher({
            method: transformed.method,
            url: req.url,
            headers: outboundHeaders,
            body: transformed.body,
            timeout_ms: req.timeout_seconds * 1000,
            pinned,
            max_response_bytes: maxResponseBytes,
          });
        } catch (err) {
          if (err instanceof EgressResponseTooLargeError) {
            return reply.code(502).send({ detail: err.message });
          }
          const name = err instanceof Error ? err.name : "Error";
          return reply.code(502).send({ detail: `UPSTREAM_EGRESS_ERROR: ${name}` });
        }
        if (upstreamResp.status >= 300 && upstreamResp.status < 400) {
          return reply.code(403).send({
            detail: `UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED:${upstreamResp.status}`,
          });
        }
        if (Buffer.byteLength(upstreamResp.text, "utf8") > maxResponseBytes) {
          return reply.code(502).send({
            detail: `UPSTREAM_RESPONSE_EXCEEDS_LIMIT:${maxResponseBytes}`,
          });
        }
        statusCode = upstreamResp.status;
        rawResponse = upstreamResp.text;
        upstreamForwarded = true;
        for (const [hk, hv] of Object.entries(upstreamResp.headers)) {
          if (!SCRUBBED_RESP_HEADERS.has(hk.toLowerCase())) {
            const [scrubbedHv] = dlp.redactText(hv);
            safeRespHeaders[hk] = scrubbedHv;
          }
        }
      } else {
        rawResponse = `OK upstream=${pinned.hostname}(${pinned.pinned_ip}) path=${transformed.path}`;
      }

      const [scrubbedResp, redactions] = dlp.redactText(rawResponse);
      return {
        status_code: statusCode,
        upstream_forwarded: upstreamForwarded,
        pinned_ip: pinned.pinned_ip,
        sni_host: pinned.sni_host,
        rewritten_path: transformed.path,
        injected_binding_ids: transformed.injected_binding_ids,
        sigv4_resigned: transformed.sigv4_resigned,
        accept_encoding_enforced: pinned.safe_accept_encoding,
        scrubbed_url_log: scrubUrlsForLogs(req.url),
        dlp_redactions: redactions,
        response_headers: safeRespHeaders,
        response_body: scrubbedResp,
      };
    },
  );

  app.get(
    "/proxy/audit",
    { preHandler: [requireControlPlaneAuth] },
    async () => ({
      decisions: credBroker.audit_decisions,
    }),
  );

  return app;
}
